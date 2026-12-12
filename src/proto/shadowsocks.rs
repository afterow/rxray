//! Shadowsocks legacy AEAD（`aes-128-gcm`、`aes-256-gcm`、
//! `chacha20-ietf-poly1305`）：主密钥由 `EVP_BytesToKey(MD5)` 派生，每
//! 连接子密钥由 `HKDF-SHA1(master, salt, "ss-subkey")` 派生，之后是
//! 经典分帧 `[sealed len][sealed payload]`，其中长度与
//! 载荷各自维护自己的小端 nonce 计数器。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::hmac;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// ---------------------------------------------------------------------------
// transport 层原始字节计数
//
// 官方把 `stat.CounterConnection` 包在 transport 连接上（
// `app/proxyman/inbound/worker.go`），所以 shadowsocks 入站的
// `inbound>>>tag>>>traffic>>>uplink/downlink` 记的是 socket 上的加密字节：
// salt + 每块的长度/tag + 随机 padding，全都算。解密后的 payload 层推不出这些
// 开销（ss-2022 的 padding 每次随机），只能在 socket 层数。
// ---------------------------------------------------------------------------

/// 包在 socket 上，按方向累加**原始**字节：读到的是客户端上行，写出的是下行。
pub struct CountingStream<S> {
    inner: S,
    up: std::sync::Arc<std::sync::atomic::AtomicU64>,
    down: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<S> CountingStream<S> {
    pub fn new(
        inner: S,
        up: std::sync::Arc<std::sync::atomic::AtomicU64>,
        down: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self { inner, up, down }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                this.up
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            if *n > 0 {
                this.down
                    .fetch_add(*n as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 连接结束时把累计的原始字节写进 `inbound>>>tag>>>traffic`。
///
/// 用 Drop 而不是在每个返回分支上手写：shadowsocks 的连接有多条提前返回
/// （读 50 字节失败、user 匹配失败、地址解析失败、finalRules 拦截），官方
/// 在这些路径上也已经把读到的字节算进去了。
pub struct TransportStatGuard {
    tag: String,
    up: std::sync::Arc<std::sync::atomic::AtomicU64>,
    down: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl TransportStatGuard {
    pub fn new(
        tag: String,
        up: std::sync::Arc<std::sync::atomic::AtomicU64>,
        down: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        crate::stats::mark_inbound_transport_metered(&tag);
        Self { tag, up, down }
    }
}

impl Drop for TransportStatGuard {
    fn drop(&mut self) {
        let up = self.up.load(std::sync::atomic::Ordering::Relaxed);
        let down = self.down.load(std::sync::atomic::Ordering::Relaxed);
        if up > 0 || down > 0 {
            crate::stats::add_inbound_raw(&self.tag, up, down);
        }
    }
}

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

    /// 主密钥 → 针对 `salt` 的本次连接 AEAD 密钥。
    fn sinkey(self, password: &str, salt: &[u8]) -> LessSafeKey {
        let master = evp_bytes_to_key(password.as_bytes(), self.key_len());
        let sub = subkey(&master, salt, self);
        UnboundKey::new(self.algorithm(), &sub)
            .map(LessSafeKey::new)
            .expect("valid key length")
    }
}

/// OpenSSL 的 `EVP_BytesToKey`（MD5、无盐、单次迭代）—— 各
/// shadowsocks 实现共用的密钥派生方式。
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

/// HKDF-SHA1，`salt` 作 extract 盐，info 为 `"ss-subkey"`。
pub fn subkey(master: &[u8], salt: &[u8], method: Method) -> Vec<u8> {
    let prk_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = hmac::sign(&prk_key, master);
    let prk_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, prk.as_ref());
    // 只需要一块：SHA1 输出 20 字节，用
    // 计数器 0x01 扩展；更长的密钥从同一批块里截断。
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

/// 运行在传输层 `S` 之上的 shadowsocks AEAD 流。
///
/// 两个方向彼此独立：先写的一侧先发出自己的
/// 随机 salt（xray 的 `WriteTCPResponse` 也这样做），对端在首个帧
/// 之前读到该 salt，每个方向各自维护 nonce 计数器，
/// 由长度帧和载荷帧共用。
pub struct SsIo<S> {
    inner: S,
    method: Method,
    master: Vec<u8>,
    rkey: Option<LessSafeKey>,
    wkey: Option<LessSafeKey>,
    /// 接收方向的 nonce 计数器（长度帧与载荷帧共用）。
    read_nonce: u64,
    /// 发送方向的 nonce 计数器。
    write_nonce: u64,
    /// 待写入 `inner` 的密文（开头可能是我们的 salt）。
    out: Vec<u8>,
    /// 从 `inner` 读到、尚未解密的密文。
    in_buf: Vec<u8>,
    /// 等待交给读方的明文。
    plain: Vec<u8>,
    /// 当前正在收集的帧的载荷长度（0 表示正在读长度）。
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

    /// 装好写密钥，并把我们的 salt 写到 `out` 开头。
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

/// legacy AEAD 的 UDP 包：随机 salt + `AEAD(subkey, nonce=0, plaintext)`。
/// 每个数据报相互独立，因此 nonce 全零（SIP002）。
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

/// 解一个 legacy AEAD UDP 包；`None` 表示密钥不对、被截断或损坏。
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

/// 服务端构造（线上行为完全相同，保留以便阅读）。
pub type ServerIo<S> = SsIo<S>;

/// 入站用户表的一项。`password` 在 ss-2022 多用户形态下是用户 PSK，
/// 在 legacy 与单用户形态下就是登录口令。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserEntry {
    pub password: String,
    pub email: String,
    pub level: u32,
}

/// 用户表内容：`cipher` 是这个入站的加密方法（`GetInboundUsers` 要回填
/// `account.cipherType`），`multi` 表示配置里写了 `clients`（ss-2022 多用户形态），
/// `entries` 是全部账号。
#[derive(Clone, Debug, Default)]
pub struct Users {
    pub cipher: String,
    pub multi: bool,
    pub entries: Vec<UserEntry>,
}

/// 入站运行期用户表：`api adu` / `api rmu` 改的就是它。
///
/// 官方 `proxy/shadowsocks` 的 `MemoryValidator` 是 `UserManager`，改完当场生效；
/// rxray 早先把口令拷进监听循环，`adu` 只改了 API 快照、实际连不上。
/// 监听循环每接一个连接读一次这张表，`adu` 加的口令下一连接就能用。
pub type UserTable = std::sync::Arc<std::sync::RwLock<Users>>;

pub fn new_user_table(cipher: String, multi: bool, entries: Vec<UserEntry>) -> UserTable {
    std::sync::Arc::new(std::sync::RwLock::new(Users {
        cipher,
        multi,
        entries,
    }))
}

/// 读一份快照再放锁，避免把读锁跨 `await` 持有。
pub fn snapshot(table: &UserTable) -> Users {
    table.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// 配置里的 legacy method 字符串 → protobuf 的 `CipherType` 枚举名。
/// ss-2022 走另一套 typed message（`shadowsocks_2022.ServerConfig`），没有这个字段，
/// 所以这里返回 `UNKNOWN`。
pub fn cipher_type_name(text: &str) -> &'static str {
    match text.to_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => "AES_128_GCM",
        "aes-256-gcm" | "aead_aes_256_gcm" => "AES_256_GCM",
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => {
            "CHACHA20_POLY1305"
        }
        _ => "UNKNOWN",
    }
}

/// 服务端侧：同一类型，收到的 salt 在首次读取时惰性读入。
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

/// 出站路径使用的客户端构造。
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
        // 背压：限制套接字前面可以堆积多少密文。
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

/// shadowsocks 使用的 SOCKS5 风格目标头：`ATYP + addr + port`。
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

/// 服务端侧把目标头读回来。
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

    /// transport 层计数：读到的是上行、写出的是下行，且统计的是**原始**字节
    /// （这里用明文 duplex 模拟 socket，只需验证两个方向分开计数、不重复）。
    #[tokio::test]
    async fn counting_stream_counts_each_direction() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, server) = tokio::io::duplex(64);
        let up = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let down = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut counted = CountingStream::new(server, up.clone(), down.clone());

        client.write_all(b"abcde").await.unwrap();
        let mut buf = [0u8; 8];
        let n = counted.read(&mut buf).await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(up.load(std::sync::atomic::Ordering::Relaxed), 5);
        assert_eq!(down.load(std::sync::atomic::Ordering::Relaxed), 0);

        counted.write_all(b"xy").await.unwrap();
        assert_eq!(down.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert_eq!(up.load(std::sync::atomic::Ordering::Relaxed), 5);
    }

    /// guard 在 Drop 时把累计值一次性写进 `inbound>>>tag>>>traffic`，
    /// 并且声明该 tag 由 transport 层记账后，dispatcher 的 payload 记账
    /// 不会再加一遍（否则上行会被算两次：加密字节 + 明文 payload）。
    #[tokio::test]
    async fn transport_stat_guard_records_raw_and_suppresses_dispatcher() {
        let tag = format!("ss-stat-{}", std::process::id());
        let up = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(96));
        let down = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        {
            let _g = TransportStatGuard::new(tag.clone(), up, down);
            // dispatcher 视角的 payload 记账：应被忽略。
            crate::stats::add_inbound(&tag, 5, 5);
        }
        let rows: std::collections::HashMap<String, u64> =
            crate::stats::query(&tag, false).into_iter().collect();
        assert_eq!(
            rows.get(&format!("inbound>>>{tag}>>>traffic>>>uplink")),
            Some(&96)
        );
        assert_eq!(
            rows.get(&format!("inbound>>>{tag}>>>traffic>>>downlink")),
            Some(&0)
        );
    }

    #[test]
    fn key_derivation_is_stable() {
        // EVP_BytesToKey("foobar", 32) 是众所周知的 shadowsocks 向量。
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
        // 同一口令、不同长度前缀，结果必须只差一个截断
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

#[test]
fn method_parse_and_key_len() {
    assert!(matches!(
        Method::parse("aes-128-gcm"),
        Some(Method::Aes128Gcm)
    ));
    assert!(matches!(
        Method::parse("aes-256-gcm"),
        Some(Method::Aes256Gcm)
    ));
    assert!(matches!(
        Method::parse("chacha20-ietf-poly1305"),
        Some(Method::ChaCha20IetfPoly1305)
    ));
    assert!(matches!(
        Method::parse("chacha20-poly1305"),
        Some(Method::ChaCha20IetfPoly1305)
    ));
    assert_eq!(Method::parse("aes-128-cfb"), None);
    assert_eq!(Method::parse(""), None);
    assert_eq!(Method::Aes128Gcm.key_len(), 16);
    assert_eq!(Method::Aes256Gcm.key_len(), 32);
    assert_eq!(Method::ChaCha20IetfPoly1305.key_len(), 32);
}

#[test]
fn nonce_bytes_little_endian() {
    assert_eq!(nonce_bytes(0), [0u8; 12]);
    assert_eq!(nonce_bytes(1), [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        nonce_bytes(0x0102_0304_0506_0708),
        [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0, 0, 0, 0]
    );
    let n = nonce_bytes(u64::MAX);
    assert_eq!(&n[..8], &[0xff; 8]);
    assert_eq!(&n[8..], &[0u8; 4]);
}

#[test]
fn seal_open_udp_roundtrip_and_reject() {
    for method in [
        Method::Aes128Gcm,
        Method::Aes256Gcm,
        Method::ChaCha20IetfPoly1305,
    ] {
        let packet = seal_udp(method, "secret-password", b"hello udp");
        // 包长 = salt(key_len) + 明文 + 16 字节 AEAD tag
        assert_eq!(packet.len(), method.key_len() + b"hello udp".len() + 16);
        let plain = open_udp(method, "secret-password", &packet).expect("open");
        assert_eq!(plain, b"hello udp");
        // 错误口令 → 认证失败
        assert!(open_udp(method, "wrong-password", &packet).is_none());
        // 截断末字节 → 无法解开
        assert!(open_udp(method, "secret-password", &packet[..packet.len() - 1]).is_none());
        // 过短包 → None
        assert!(open_udp(method, "secret-password", &[0u8; 4]).is_none());
    }
}

#[test]
fn cipher_type_name_mapping() {
    assert_eq!(cipher_type_name("aes-128-gcm"), "AES_128_GCM");
    assert_eq!(cipher_type_name("AES-128-GCM"), "AES_128_GCM");
    assert_eq!(cipher_type_name("aead_aes_256_gcm"), "AES_256_GCM");
    assert_eq!(cipher_type_name("chacha20-poly1305"), "CHACHA20_POLY1305");
    assert_eq!(
        cipher_type_name("chacha20-ietf-poly1305"),
        "CHACHA20_POLY1305"
    );
    assert_eq!(cipher_type_name("aes-128-cfb"), "UNKNOWN");
    assert_eq!(cipher_type_name(""), "UNKNOWN");
}

#[test]
fn user_table_snapshot_is_independent() {
    let entries = vec![
        UserEntry {
            password: "p1".into(),
            email: "a@x".into(),
            level: 1,
        },
        UserEntry {
            password: "p2".into(),
            email: String::new(),
            level: 0,
        },
    ];
    let table = new_user_table("aes-256-gcm".into(), true, entries.clone());
    let snap = snapshot(&table);
    assert_eq!(snap.cipher, "aes-256-gcm");
    assert!(snap.multi);
    assert_eq!(snap.entries.len(), 2);
    assert_eq!(snap.entries[0].password, "p1");

    // 快照是克隆：写锁新增条目不影响已取出的快照
    table.write().unwrap().entries.push(UserEntry {
        password: "p3".into(),
        email: String::new(),
        level: 0,
    });
    assert_eq!(snap.entries.len(), 2);
    let snap2 = snapshot(&table);
    assert_eq!(snap2.entries.len(), 3);
}
