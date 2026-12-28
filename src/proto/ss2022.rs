//! Shadowsocks 2022（SIP022）：BLAKE3 会话子密钥、AEAD 长度与载荷
//! 分块、独立流头、`2022-blake3-*` 系列方法。
//!
//! 线上格式（按代理流）：
//!   salt | AEAD(固定头) | AEAD(可变头) | [AEAD(len) AEAD(payload)]*
//! 响应方向上的固定头同时充当第一个长度。

use crate::util::lockok::LockOk;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use base64::Engine as _;
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// 2022 版 Alice/Bob 方法。与 legacy AEAD 不同，PSK 是
/// 原样使用的（配置里为 base64），绝不从口令派生。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Method {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "2022-blake3-aes-128-gcm" => Some(Method::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Method::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" | "2022-blake3-chacha20-ietf-poly1305" => {
                Some(Method::ChaCha20Poly1305)
            }
            _ => None,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Method::Aes128Gcm => 16,
            Method::Aes256Gcm | Method::ChaCha20Poly1305 => 32,
        }
    }

    fn algorithm(self) -> &'static ring::aead::Algorithm {
        match self {
            Method::Aes128Gcm => &AES_128_GCM,
            Method::Aes256Gcm => &AES_256_GCM,
            Method::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

const KEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

/// `blake3::derive_key(context, psk || salt)`，按方法要求的密钥长度截断。
fn session_key(psk: &[u8], salt: &[u8], method: Method) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    let out = blake3::derive_key(KEY_CONTEXT, &km);
    out[..method.key_len()].to_vec()
}

/// `blake3::derive_key("shadowsocks 2022 identity subkey", psk || salt)`。
fn identity_key(psk: &[u8], salt: &[u8], method: Method) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    let out = blake3::derive_key(IDENTITY_CONTEXT, &km);
    out[..method.key_len()].to_vec()
}

/// `blake3_512(userPSK)[..16]`，即 EIH 块携带的身份标识。
pub(crate) fn psk_hash(psk: &[u8]) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(psk);
    let mut full = [0u8; 64];
    h.finalize_xof().fill(&mut full);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn ecb_block(method: Method, key: &[u8], block: &mut [u8; 16], encrypt: bool) -> io::Result<()> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_string());
    match method {
        Method::Aes128Gcm => {
            let c = aes::Aes128::new_from_slice(key)
                .map_err(|_| invalid("ss2022: bad identity key"))?;
            let b = aes::cipher::generic_array::GenericArray::from_mut_slice(block);
            if encrypt {
                c.encrypt_block(b);
            } else {
                c.decrypt_block(b);
            }
        }
        Method::Aes256Gcm => {
            let c = aes::Aes256::new_from_slice(key)
                .map_err(|_| invalid("ss2022: bad identity key"))?;
            let b = aes::cipher::generic_array::GenericArray::from_mut_slice(block);
            if encrypt {
                c.encrypt_block(b);
            } else {
                c.decrypt_block(b);
            }
        }
        Method::ChaCha20Poly1305 => {
            return Err(invalid(
                "shadowsocks-2022 multi-user: only blake3-aes-*-gcm is supported",
            ))
        }
    }
    Ok(())
}

/// 拆分客户端 PSK 链（`psk1:psk2`）并校验每把密钥的长度。
fn parse_psk_chain(password: &str, method: Method) -> io::Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for part in password.split(':') {
        let psk = decode_psk(part)?;
        if psk.len() != method.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowsocks-2022: PSK length does not match the method",
            ));
        }
        out.push(psk);
    }
    Ok(out)
}

/// 配置中的 base64 PSK；标准与 URL-safe 两种字母表都接受。
pub(crate) fn decode_psk(password: &str) -> io::Result<Vec<u8>> {
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
    ] {
        if let Ok(v) = engine.decode(password.trim()) {
            return Ok(v);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "shadowsocks-2022: password must be a base64 PSK",
    ))
}

fn nonce_bytes(counter: u64) -> [u8; 12] {
    // u96 小端计数器；这里实际只用到低 64 位。
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

fn seal(key: &LessSafeKey, plain: &[u8], counter: u64) -> Vec<u8> {
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes(counter)),
        Aad::empty(),
        &mut buf,
    )
    .expect("aead seal");
    buf
}

fn open(key: &LessSafeKey, cipher: &[u8], counter: u64) -> io::Result<Vec<u8>> {
    let mut buf = cipher.to_vec();
    key.open_in_place(
        Nonce::assume_unique_for_key(nonce_bytes(counter)),
        Aad::empty(),
        &mut buf,
    )
    .map(|p| p.to_vec())
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "shadowsocks-2022: bad tag"))
}

/// 官方 `antireplay.NewMapFilter[[32]byte](60)`：60 秒窗口内 salt 不得重复
/// （SIP022 的 replay 防护，入站侧在解出请求头之后检查）。
pub struct SaltFilter {
    ttl: std::time::Duration,
    seen: std::sync::Mutex<std::collections::HashMap<Vec<u8>, std::time::Instant>>,
}

impl SaltFilter {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            ttl: std::time::Duration::from_secs(ttl_secs),
            seen: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// `true` = 首次出现（放行）；`false` = 窗口内重复（官方 `salt not unique`）。
    pub fn check(&self, salt: &[u8]) -> bool {
        let now = std::time::Instant::now();
        let mut g = self.seen.lock_ok();
        g.retain(|_, t| now.duration_since(*t) < self.ttl);
        if g.contains_key(salt) {
            false
        } else {
            g.insert(salt.to_vec(), now);
            true
        }
    }
}

/// 官方的 AEAD 失败链：`failed to decrypt … > cipher: message authentication failed`。
fn decrypt_err(stage: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{stage} > cipher: message authentication failed"),
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn put_addr(buf: &mut Vec<u8>, host: &str, port: u16) {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        buf.push(1);
        buf.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        buf.push(4);
        buf.extend_from_slice(&ip.octets());
    } else {
        buf.push(3);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    buf.extend_from_slice(&port.to_be_bytes());
}

fn read_addr(buf: &[u8]) -> Option<(String, u16, usize)> {
    let atyp = *buf.first()?;
    match atyp {
        1 if buf.len() >= 7 => {
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            Some((ip.to_string(), u16::from_be_bytes([buf[5], buf[6]]), 7))
        }
        4 if buf.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(o);
            Some((ip.to_string(), u16::from_be_bytes([buf[17], buf[18]]), 19))
        }
        3 if buf.len() >= 2 => {
            let l = buf[1] as usize;
            if buf.len() < 2 + l + 2 {
                return None;
            }
            let host = String::from_utf8(buf[2..2 + l].to_vec()).ok()?;
            let port = u16::from_be_bytes([buf[2 + l], buf[3 + l]]);
            Some((host, port, 4 + l))
        }
        _ => None,
    }
}

/// 一条 shadowsocks-2022 代理流（请求方向或响应方向）。
pub struct Ss2022Io<S> {
    /// 多用户服务端：EIH 反查命中的 `users` 下标（用于 user 级统计）。
    pub chosen_user: Option<usize>,
    inner: S,
    method: Method,
    psk: Vec<u8>,
    /// 客户端 PSK 链（`master:user`）；由最后一项加密会话。
    chain: Vec<Vec<u8>>,
    /// 服务端多用户 master PSK（EIH 密钥）。
    master: Option<Vec<u8>>,
    /// 服务端用户 PSK，按 `psk_hash` 索引。
    users: Vec<Vec<u8>>,
    is_client: bool,

    // 写侧
    wkey: Option<LessSafeKey>,
    wnonce: u64,
    out: Vec<u8>,
    own_salt: Vec<u8>,
    peer_request_salt: Vec<u8>,
    w_header_sent: bool,

    // 读侧
    rkey: Option<LessSafeKey>,
    rnonce: u64,
    in_buf: Vec<u8>,
    plain: Vec<u8>,
    want: usize,
    r_header_done: bool,
    eof: bool,
    /// 入站的 salt 反重放（客户端为 None）
    replay: Option<std::sync::Arc<SaltFilter>>,
}

impl<S> Ss2022Io<S> {
    /// 挂上入站的 salt 反重放表（官方 `Inbound.saltFilter`，所有连接共享）。
    pub fn set_salt_filter(&mut self, f: std::sync::Arc<SaltFilter>) {
        self.replay = Some(f);
    }

    fn new(inner: S, method: Method, password: &str, is_client: bool) -> io::Result<Self> {
        let psk = decode_psk(password)?;
        if psk.len() != method.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "shadowsocks-2022: {} needs a {}-byte PSK",
                    match method {
                        Method::Aes128Gcm => "2022-blake3-aes-128-gcm",
                        Method::Aes256Gcm => "2022-blake3-aes-256-gcm",
                        Method::ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
                    },
                    method.key_len()
                ),
            ));
        }
        Self::with_psk(inner, method, psk, is_client)
    }

    fn with_psk(inner: S, method: Method, psk: Vec<u8>, is_client: bool) -> io::Result<Self> {
        Ok(Self {
            inner,
            method,
            psk: psk.clone(),
            chain: vec![psk],
            master: None,
            users: Vec::new(),
            is_client,
            chosen_user: None,
            wkey: None,
            wnonce: 0,
            out: Vec::new(),
            own_salt: Vec::new(),
            peer_request_salt: Vec::new(),
            w_header_sent: false,
            rkey: None,
            rnonce: 0,
            in_buf: Vec::new(),
            plain: Vec::new(),
            want: 0,
            r_header_done: false,
            eof: false,
            replay: None,
        })
    }

    fn start_salt(&mut self) {
        if self.wkey.is_some() {
            return;
        }
        let mut salt = vec![0u8; self.method.key_len()];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt[..]);
        let sub = session_key(&self.psk, &salt, self.method);
        self.wkey = Some(
            UnboundKey::new(self.method.algorithm(), &sub)
                .map(LessSafeKey::new)
                .expect("key length"),
        );
        self.out.extend_from_slice(&salt);
        if self.own_salt.is_empty() {
            self.own_salt = salt;
        }
    }

    fn w(&self) -> &LessSafeKey {
        self.wkey.as_ref().expect("write key")
    }

    fn r(&self) -> &LessSafeKey {
        self.rkey.as_ref().expect("read key")
    }
}

/// 客户端构造：完成 PSK 解码，请求头由
/// [`Ss2022Io::write_request_header`] 写出。
pub fn client<S>(inner: S, method: Method, password: &str) -> io::Result<Ss2022Io<S>> {
    Ss2022Io::new(inner, method, password, true)
}

/// 带 EIH PSK 链（`master:user`）的客户端：salt 之后紧跟
/// `AES-ECB(identitySubKey(psk[i], salt))` 作用于 `blake3_512(psk[i+1])[..16]`，
/// 会话本身使用最后一把 PSK。
pub fn client_chain<S>(inner: S, method: Method, password: &str) -> io::Result<Ss2022Io<S>> {
    if password.contains(':') {
        let chain = parse_psk_chain(password, method)?;
        let last = chain.last().cloned().expect("chain is non-empty");
        let mut io = Ss2022Io::with_psk(inner, method, last, true)?;
        io.chain = chain;
        Ok(io)
    } else {
        client(inner, method, password)
    }
}

/// 服务端构造：头部由 [`Ss2022Io::read_request_header`] 解析。
pub fn server<S>(inner: S, method: Method, password: &str) -> io::Result<Ss2022Io<S>> {
    Ss2022Io::new(inner, method, password, false)
}

/// 多用户服务端（官方 `MultiUserServerConfig`）：`master` 解开
/// 一跳 EIH 块，恢复出的哈希选中某个用户 PSK，该 PSK
/// 与收到的 salt 一起派生会话密钥。
pub fn server_multi<S>(
    inner: S,
    method: Method,
    master: &str,
    users: &[String],
) -> io::Result<Ss2022Io<S>> {
    let master_psk = decode_psk(master)?;
    if master_psk.len() != method.key_len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shadowsocks-2022 multi-user: master key length does not match the method",
        ));
    }
    let mut parsed = Vec::new();
    for u in users {
        let psk = decode_psk(u)?;
        if psk.len() != method.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowsocks-2022 multi-user: user key length does not match the method",
            ));
        }
        parsed.push(psk);
    }
    let mut io = Ss2022Io::new(inner, method, master, false)?;
    io.master = Some(master_psk);
    io.users = parsed;
    Ok(io)
}

impl<S> Ss2022Io<S> {
    async fn read_salt_and_key(&mut self) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.rkey.is_some() {
            return Ok(());
        }
        let klen = self.method.key_len();
        let mut salt = vec![0u8; klen];
        // 官方 `processTCP` 一次 `Read(headerLen)`，读不满统一报这句（SIP022 §3.1.4）。
        self.inner.read_exact(&mut salt).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "failed to read complete handshake header",
            )
        })?;
        let session_psk = if let Some(master) = self.master.clone() {
            // 一跳 EIH：16 字节 AES 块，密钥为 identitySubKey(master, salt)。
            let mut block = [0u8; 16];
            self.inner.read_exact(&mut block).await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to read complete handshake header",
                )
            })?;
            let key = identity_key(&master, &salt, self.method);
            ecb_block(self.method, &key, &mut block, false)?;
            let hit = self
                .users
                .iter()
                .enumerate()
                .find(|(_, u)| psk_hash(u) == block);
            self.chosen_user = hit.as_ref().map(|(i, _)| *i);
            // 官方 `inbound_multi.go` 查不到 pskHash 时返回 `ErrInvalidRequest`
            // （`shadowsocks_2022.go`: `errors.New("invalid request")`），由
            // `app/proxyman/inbound` 打成 `connection ends > proxy/shadowsocks_2022: invalid request`。
            let user = hit
                .map(|(_, u)| u)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid request"))?
                .clone();
            self.psk = user.clone();
            user
        } else {
            self.psk.clone()
        };
        let sub = session_key(&session_psk, &salt, self.method);
        self.rkey = Some(
            UnboundKey::new(self.method.algorithm(), &sub)
                .map(LessSafeKey::new)
                .expect("key length"),
        );
        if !self.is_client {
            self.peer_request_salt = salt;
        }
        Ok(())
    }

    /// 客户端：写出 salt + 固定头 + 可变头（地址与填充）。
    pub async fn write_request_header(
        &mut self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let payload_len = payload.len();
        if self.w_header_sent {
            return Ok(());
        }
        self.start_salt();
        // EIH 链：每个中间 PSK 一个 AES 块，都绑定本次 salt。
        let salt = self.own_salt.clone();
        for i in 0..self.chain.len().saturating_sub(1) {
            let key = identity_key(&self.chain[i], &salt, self.method);
            let mut block = psk_hash(&self.chain[i + 1]);
            ecb_block(self.method, &key, &mut block, true)?;
            self.out.extend_from_slice(&block);
        }
        let mut var = Vec::new();
        put_addr(&mut var, host, port);
        // 官方 `proxy/shadowsocks_2022/stream.go` 的 `WriteTCPRequest`：
        // 载荷小于 `MaxPaddingLength`(900) 时填 `mrand.IntN(900)+1` 字节，
        // 填充内容是 `zeroPadding`，即全零。规范只要求此时非零，官方取的是
        // 1..900 的随机长度 + 零填充，两者都影响抗审查时首包长度的分布。
        let pad_len: u16 = if payload_len < MAX_PADDING_LEN as usize {
            (rand::random::<u16>() % MAX_PADDING_LEN) + 1
        } else {
            0
        };
        var.extend_from_slice(&pad_len.to_be_bytes());
        var.resize(var.len() + pad_len as usize, 0);
        // 官方把首批载荷一起塞进可变头（`WriteTCPRequest(dest, salt, payload)`），
        // 这里能拿到就一起写，拿不到就按空载荷处理（规范要求此时填充非零）。
        var.extend_from_slice(payload);

        let mut fixed = Vec::with_capacity(11);
        fixed.push(0u8); // client stream
        fixed.extend_from_slice(&now_secs().to_be_bytes());
        fixed.extend_from_slice(&(var.len() as u16).to_be_bytes());

        let fixed_ct = seal(self.w(), &fixed, self.wnonce);
        self.wnonce += 1;
        let var_ct = seal(self.w(), &var, self.wnonce);
        self.wnonce += 1;
        self.out.extend_from_slice(&fixed_ct);
        self.out.extend_from_slice(&var_ct);
        self.w_header_sent = true;
        self.inner.write_all(&self.out).await?;
        self.out.clear();
        Ok(())
    }

    /// 服务端：读 salt 与两段头，返回目标地址。
    pub async fn read_request_header(&mut self) -> io::Result<(String, u16)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.read_salt_and_key().await?;
        let mut fixed_ct = vec![0u8; 11 + 16];
        self.inner.read_exact(&mut fixed_ct).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "failed to read complete handshake header",
            )
        })?;
        let fixed = open(self.r(), &fixed_ct, self.rnonce)
            .map_err(|_| decrypt_err("failed to decrypt client request header"))?;
        self.rnonce += 1;
        if fixed[0] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad header type",
            ));
        }
        // 官方 `math.Abs(now - epoch) > 30` → `bad timestamp`。
        let ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
        if (ts as i64 - now_secs() as i64).abs() > 30 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad timestamp"));
        }
        let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
        if var_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid request",
            ));
        }

        let mut var_ct = vec![0u8; var_len + 16];
        self.inner
            .read_exact(&mut var_ct)
            .await
            .map_err(|e| io::Error::new(e.kind(), "unexpected EOF"))?;
        let var = open(self.r(), &var_ct, self.rnonce)
            .map_err(|_| decrypt_err("failed to decrypt variable request header"))?;
        self.rnonce += 1;

        let (host, port, off) = read_addr(&var)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown address type"))?;
        if var.len() < off + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet too short",
            ));
        }
        let pad_len = u16::from_be_bytes([var[off], var[off + 1]]) as usize;
        let payload_off = off + 2 + pad_len;
        if var.len() < payload_off {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad request: missing payload or padding",
            ));
        }
        let payload = &var[payload_off..];
        if payload.is_empty() && pad_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request without payload and padding is not allowed",
            ));
        }
        // 官方在解出请求头之后才查 salt 表（`InitServerStream` 的顺序）。
        if let Some(f) = self.replay.as_ref() {
            if !f.check(&self.peer_request_salt.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "salt not unique",
                ));
            }
        }
        if !payload.is_empty() {
            self.plain.extend_from_slice(payload);
        }
        self.r_header_done = true;
        Ok((host, port))
    }

    /// 客户端：消费响应方向的 salt 与固定头，二者已经在
    /// `in_buf` 里。固定头的长度字段就是第一个载荷块的大小。
    fn parse_response_header(&mut self) -> io::Result<()> {
        let klen = self.method.key_len();
        let salt_len = klen;
        let fixed_len = 11 + klen + 16;
        if self.in_buf.len() < salt_len + fixed_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "ss2022: short response",
            ));
        }
        if self.rkey.is_none() {
            let salt = self.in_buf[..salt_len].to_vec();
            let sub = session_key(&self.psk, &salt, self.method);
            self.rkey = Some(
                UnboundKey::new(self.method.algorithm(), &sub)
                    .map(LessSafeKey::new)
                    .expect("key length"),
            );
        }
        self.in_buf.drain(..salt_len);
        let fixed_ct = self.in_buf[..fixed_len].to_vec();
        self.in_buf.drain(..fixed_len);
        let fixed = open(self.r(), &fixed_ct, self.rnonce)?;
        self.rnonce += 1;
        if fixed[0] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022: not a response",
            ));
        }
        let ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
        if (ts as i64 - now_secs() as i64).abs() > 60 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ss2022: replay"));
        }
        if self.own_salt.is_empty() || fixed[9..9 + klen] != self.own_salt[..] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022: response salt mismatch",
            ));
        }
        self.want = u16::from_be_bytes([fixed[9 + klen], fixed[10 + klen]]) as usize;
        self.r_header_done = true;
        if self.want == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022: empty response",
            ));
        }
        Ok(())
    }

    /// 服务端：写出 salt 与响应头；固定头的长度字段
    /// 就是第一个载荷大小，因此首个载荷随之一起发出。
    fn start_response(&mut self, first_len: usize) {
        self.start_salt();
        let mut fixed = Vec::with_capacity(11 + self.peer_request_salt.len());
        fixed.push(1u8); // server stream
        fixed.extend_from_slice(&now_secs().to_be_bytes());
        fixed.extend_from_slice(&self.peer_request_salt);
        fixed.extend_from_slice(&(first_len as u16).to_be_bytes());
        let ct = seal(self.w(), &fixed, self.wnonce);
        self.wnonce += 1;
        self.out.extend_from_slice(&ct);
        self.w_header_sent = true;
    }

    fn append_chunk(&mut self, data: &[u8]) {
        let len_ct = seal(self.w(), &(data.len() as u16).to_be_bytes(), self.wnonce);
        self.wnonce += 1;
        let pay_ct = seal(self.w(), data, self.wnonce);
        self.wnonce += 1;
        self.out.extend_from_slice(&len_ct);
        self.out.extend_from_slice(&pay_ct);
    }
}

const MAX_CHUNK: usize = 0xFFFF;

/// 官方 `MaxPaddingLength`：首包可变头里的随机填充上限（`IntN(900)+1`）。
const MAX_PADDING_LEN: u16 = 900;

impl<S: AsyncRead + Unpin> AsyncRead for Ss2022Io<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.r_header_done && !self.is_client {
            return Poll::Ready(Err(io::Error::other("ss2022: header not read yet")));
        }
        // 服务端把头部与首个载荷一起发出，因此
        // 客户端不能在读数据前阻塞等待头部。
        while self.is_client && !self.r_header_done {
            // 响应头 = 服务端 salt(key_len) + AEAD(1 类型 + 8 时间戳 + key_len 回显
            // 客户端 salt + 2 首块长度)，标签 16 字节。首块载荷紧随其后，
            // 其长度由 fixed 里的 u16 给出，无法预先并入阈值——按官方布局只等到 fixed 收全。
            let need = self.method.key_len() + (11 + self.method.key_len() + 16);
            if self.in_buf.len() >= need {
                if let Err(e) = self.parse_response_header() {
                    return Poll::Ready(Err(e));
                }
                break;
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ss2022: eof before response header",
                        )));
                    }
                    self.in_buf.extend_from_slice(&tmp[..n]);
                }
            }
        }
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
            if self.want == 0 {
                if self.in_buf.len() >= 2 + 16 {
                    let len = self.open_len_frame()?;
                    let v = u16::from_be_bytes([len[0], len[1]]) as usize;
                    if v == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss2022: zero length chunk",
                        )));
                    }
                    self.want = v;
                    continue;
                }
            } else if self.in_buf.len() >= self.want + 16 {
                let frame = self.want + 16;
                let plain = open(self.r(), &self.in_buf[..frame], self.rnonce)?;
                self.in_buf.drain(..frame);
                self.rnonce += 1;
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

impl<S: AsyncRead + Unpin> Ss2022Io<S> {
    fn open_len_frame(&mut self) -> io::Result<Vec<u8>> {
        let ct = self.in_buf[..2 + 16].to_vec();
        let plain = open(self.r(), &ct, self.rnonce)?;
        self.in_buf.drain(..2 + 16);
        self.rnonce += 1;
        Ok(plain)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Ss2022Io<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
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

        let take = data.len().min(MAX_CHUNK);
        if !self.w_header_sent {
            // 响应方向：头部与首个载荷一起发出。
            self.start_response(take);
            let pay_ct = seal(self.w(), &data[..take], self.wnonce);
            self.wnonce += 1;
            self.out.extend_from_slice(&pay_ct);
        } else {
            self.append_chunk(&data[..take]);
        }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch418_salt_filter_rejects_replay() {
        let f = SaltFilter::new(60);
        let salt = [7u8; 32];
        assert!(f.check(&salt), "首次出现应放行");
        assert!(!f.check(&salt), "60 秒内重复应拒绝");
        let other = [8u8; 32];
        assert!(f.check(&other), "不同 salt 应放行");
    }

    #[test]
    fn identity_chain_is_recoverable() {
        use base64::Engine as _;
        let method = Method::Aes256Gcm;
        let master = vec![0x41u8; 32];
        let user = (0u8..32).collect::<Vec<u8>>();
        let salt = vec![0x5au8; 32];
        let key = identity_key(&master, &salt, method);
        let mut block = psk_hash(&user);
        let expected = block;
        ecb_block(method, &key, &mut block, true).expect("encrypt");
        assert_ne!(block, expected, "EIH block must be encrypted");
        ecb_block(method, &key, &mut block, false).expect("decrypt");
        assert_eq!(block, expected, "decrypt must recover the user hash");

        let master_b64 = base64::engine::general_purpose::STANDARD.encode(&master);
        let user_b64 = base64::engine::general_purpose::STANDARD.encode(&user);
        let chain = parse_psk_chain(&format!("{master_b64}:{user_b64}"), method).expect("chain");
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0], vec![0x41u8; 32]);
        assert_eq!(chain[1], (0u8..32).collect::<Vec<u8>>());

        // 多用户场景下 chacha 系方法被拒绝（官方限制）。
        assert!(ecb_block(Method::ChaCha20Poly1305, &key, &mut block, true).is_err());
    }

    #[tokio::test]
    async fn batch420_unknown_eih_identity_is_invalid_request() {
        use base64::Engine as _;
        let method = Method::Aes256Gcm;
        let master = base64::engine::general_purpose::STANDARD.encode(vec![0x11u8; 32]);
        let user = base64::engine::general_purpose::STANDARD.encode(vec![0x22u8; 32]);
        // 客户端发 salt + 16 字节 EIH 块（随机内容，解出的 hash 不在 users 表里）。
        let mut wire = vec![0x33u8; 32];
        wire.extend_from_slice(&[0x44u8; 16]);
        let (mut a, b) = tokio::io::duplex(128);
        use tokio::io::AsyncWriteExt as _;
        a.write_all(&wire).await.unwrap();
        let mut io = server_multi(b, method, &master, &[user]).expect("server_multi");
        let err = io.read_request_header().await.unwrap_err();
        // 官方 `ErrInvalidRequest` = `invalid request`（由 inbound 收尾行原样带出）。
        assert_eq!(err.to_string(), "invalid request");
        assert!(io.chosen_user.is_none());
    }

    /// 客户端读响应头：官方布局是「salt + AEAD(1 类型 + 8 时间戳 + 回显 salt + u16 首块长度)
    /// + AEAD(首块载荷)」，首块长度由 fixed 里的 u16 给出。此前阈值按固定的
    /// `11 + 2*key_len + 16` 估算，会把只在 fixed 收全时就该出数据的短响应一直挂着。
    #[tokio::test]
    async fn client_reads_short_response_header_without_extra_bytes() {
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let method = Method::Aes256Gcm;
        let klen = method.key_len();
        let psk = vec![0x21u8; 32];
        let pw = base64::engine::general_purpose::STANDARD.encode(&psk);
        let (mut peer, local) = tokio::io::duplex(4096);
        let mut io = client(local, method, &pw).expect("client");
        io.write_request_header("1.2.3.4", 80, b"").await.unwrap();
        let own_salt = io.own_salt.clone();
        assert_eq!(own_salt.len(), klen);

        let mut salt = vec![0x5au8; klen];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt[..]);
        let sub = session_key(&psk, &salt, method);
        let key = LessSafeKey::new(UnboundKey::new(method.algorithm(), &sub).unwrap());

        let payload = b"hello";
        let mut fixed = vec![1u8];
        fixed.extend_from_slice(&now_secs().to_be_bytes());
        fixed.extend_from_slice(&own_salt);
        fixed.extend_from_slice(&(payload.len() as u16).to_be_bytes());

        let mut wire = salt;
        wire.extend_from_slice(&seal(&key, &fixed, 0));
        wire.extend_from_slice(&seal(&key, payload, 1));
        peer.write_all(&wire).await.unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut out = [0u8; 5];
            io.read_exact(&mut out).await.unwrap();
            out
        })
        .await
        .expect("短响应头必须在 fixed 收全后即可出数据");
        assert_eq!(&got, payload);
    }

    #[test]
    fn session_key_is_stable() {
        let psk = vec![7u8; 32];
        let salt = vec![9u8; 32];
        let a = session_key(&psk, &salt, Method::Aes256Gcm);
        let b = session_key(&psk, &salt, Method::Aes256Gcm);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        let short = session_key(&psk, &salt, Method::Aes128Gcm);
        assert_eq!(short.len(), 16);
    }

    #[test]
    fn addr_round_trip() {
        let mut b = Vec::new();
        put_addr(&mut b, "example.com", 443);
        let (h, p, off) = read_addr(&b).unwrap();
        assert_eq!((h.as_str(), p), ("example.com", 443));
        assert_eq!(off, b.len());
    }

    #[test]
    fn method_parse_and_key_len() {
        assert_eq!(
            Method::parse("2022-blake3-aes-128-gcm"),
            Some(Method::Aes128Gcm)
        );
        assert_eq!(
            Method::parse("2022-blake3-aes-256-gcm"),
            Some(Method::Aes256Gcm)
        );
        assert_eq!(
            Method::parse("2022-blake3-chacha20-poly1305"),
            Some(Method::ChaCha20Poly1305)
        );
        // ietf 别名同样接受。
        assert_eq!(
            Method::parse("2022-blake3-chacha20-ietf-poly1305"),
            Some(Method::ChaCha20Poly1305)
        );
        // 精确匹配，不做 trim / 大小写归一。
        assert_eq!(Method::parse("2022-blake3-aes-128-gcm "), None);
        assert_eq!(Method::parse("aes-128-gcm"), None);
        assert_eq!(Method::parse(""), None);
        assert_eq!(Method::Aes128Gcm.key_len(), 16);
        assert_eq!(Method::Aes256Gcm.key_len(), 32);
        assert_eq!(Method::ChaCha20Poly1305.key_len(), 32);
    }

    #[test]
    fn decode_psk_accepts_standard_urlsafe_and_trims() {
        assert_eq!(decode_psk("AAAA").unwrap(), vec![0u8, 0, 0]);
        assert_eq!(decode_psk("AA==").unwrap(), vec![0u8]);
        // URL-safe 字母表（_ 与 -）。
        assert_eq!(decode_psk("____").unwrap(), vec![0xff, 0xff, 0xff]);
        assert_eq!(decode_psk("-___").unwrap(), vec![0xfb, 0xff, 0xff]);
        // 无 padding 也接受。
        assert_eq!(decode_psk("AA").unwrap(), vec![0u8]);
        // 首尾空白被 trim。
        assert_eq!(decode_psk("  AAAA  ").unwrap(), vec![0u8, 0, 0]);
        // 非法字符报错。
        assert!(decode_psk("!!!").is_err());
    }

    #[test]
    fn parse_psk_chain_single_and_length_mismatch() {
        use base64::Engine as _;
        let psk16 = base64::engine::general_purpose::STANDARD.encode(vec![0x11u8; 16]);
        let psk32 = base64::engine::general_purpose::STANDARD.encode(vec![0x22u8; 32]);
        // 单把（无冒号）。
        let chain = parse_psk_chain(&psk16, Method::Aes128Gcm).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0], vec![0x11u8; 16]);
        // 多把链。
        let chain = parse_psk_chain(&format!("{psk16}:{psk16}"), Method::Aes128Gcm).unwrap();
        assert_eq!(chain.len(), 2);
        // 长度与方法不匹配。
        assert!(parse_psk_chain(&psk32, Method::Aes128Gcm).is_err());
        // 坏 base64。
        assert!(parse_psk_chain("!!!:!!!", Method::Aes128Gcm).is_err());
    }

    #[test]
    fn nonce_bytes_is_little_endian_counter() {
        assert_eq!(nonce_bytes(0), [0u8; 12]);
        let mut one = [0u8; 12];
        one[0] = 1;
        assert_eq!(nonce_bytes(1), one);
        let n = nonce_bytes(0x0102_0304_0506_0708);
        assert_eq!(&n[..8], &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        assert_eq!(&n[8..], &[0u8; 4]);
    }

    #[test]
    fn put_read_addr_ipv4_ipv6_and_malformed() {
        // IPv4：atyp=1 + 4 字节 + 大端端口，共 7 字节。
        let mut b = Vec::new();
        put_addr(&mut b, "1.2.3.4", 80);
        assert_eq!(b, vec![1, 1, 2, 3, 4, 0, 80]);
        let (h, p, off) = read_addr(&b).unwrap();
        assert_eq!((h.as_str(), p, off), ("1.2.3.4", 80, 7));
        // IPv6：atyp=4 + 16 字节 + 端口，共 19 字节。
        let mut b = Vec::new();
        put_addr(&mut b, "::1", 443);
        assert_eq!(b[0], 4);
        assert_eq!(b.len(), 19);
        let (h, p, off) = read_addr(&b).unwrap();
        assert_eq!((h.as_str(), p, off), ("::1", 443, 19));
        // 域名：atyp=3 + 长度字节。
        let mut b = Vec::new();
        put_addr(&mut b, "a.test", 443);
        assert_eq!(b[0], 3);
        assert_eq!(b[1], 6);
        // 畸形矩阵。
        assert!(read_addr(&[]).is_none());
        assert!(read_addr(&[1, 1, 2, 3]).is_none());
        assert!(read_addr(&[4u8; 18]).is_none());
        assert!(read_addr(&[3, 5]).is_none());
        assert!(read_addr(&[3, 2, 0xff, 0xff, 0, 80]).is_none());
        assert!(read_addr(&[9]).is_none());
    }

    #[test]
    fn ecb_block_aes128_roundtrip_and_bad_key() {
        let key16 = [0x55u8; 16];
        let mut block = [0xABu8; 16];
        let orig = block;
        ecb_block(Method::Aes128Gcm, &key16, &mut block, true).unwrap();
        assert_ne!(block, orig);
        ecb_block(Method::Aes128Gcm, &key16, &mut block, false).unwrap();
        assert_eq!(block, orig);
        // 错误密钥长度：Aes128 需 16、Aes256 需 32。
        let mut b = [0u8; 16];
        assert!(ecb_block(Method::Aes128Gcm, &[0u8; 32], &mut b, true).is_err());
        assert!(ecb_block(Method::Aes256Gcm, &[0u8; 16], &mut b, true).is_err());
        // chacha 系不支持 ECB 身份块。
        assert!(ecb_block(Method::ChaCha20Poly1305, &[0u8; 32], &mut b, true).is_err());
    }

    #[test]
    fn session_identity_key_context_and_salt_sensitivity() {
        let psk = vec![7u8; 32];
        let salt1 = vec![9u8; 32];
        let salt2 = vec![10u8; 32];
        let k1 = session_key(&psk, &salt1, Method::Aes256Gcm);
        let k2 = session_key(&psk, &salt2, Method::Aes256Gcm);
        assert_ne!(k1, k2);
        // 会话子密钥与身份子密钥 context 隔离。
        let id1 = identity_key(&psk, &salt1, Method::Aes256Gcm);
        assert_ne!(k1, id1);
        // 长度按方法截断。
        assert_eq!(session_key(&psk, &salt1, Method::Aes128Gcm).len(), 16);
        assert_eq!(
            session_key(&psk, &salt1, Method::ChaCha20Poly1305).len(),
            32
        );
        assert_eq!(
            identity_key(&psk, &salt1, Method::Aes256Gcm),
            identity_key(&psk, &salt1, Method::Aes256Gcm)
        );
    }

    #[test]
    fn constructors_validate_psk_lengths() {
        use base64::Engine as _;
        let psk16 = base64::engine::general_purpose::STANDARD.encode(vec![0x11u8; 16]);
        let psk32 = base64::engine::general_purpose::STANDARD.encode(vec![0x22u8; 32]);
        // client/server 合法 PSK。
        assert!(client((), Method::Aes128Gcm, &psk16).is_ok());
        assert!(server((), Method::Aes128Gcm, &psk16).is_ok());
        // 长度不符：Aes128 需 16 字节。
        let err = match client((), Method::Aes128Gcm, &psk32) {
            Err(e) => e,
            Ok(_) => panic!("长度不符应报错"),
        };
        assert!(err.to_string().contains("needs a 16-byte PSK"), "{err}");
        assert!(server((), Method::Aes128Gcm, &psk32).is_err());
        // client_chain：无冒号退化为单 PSK；有冒号保留整条链。
        assert!(client_chain((), Method::Aes128Gcm, &psk16).is_ok());
        let io = client_chain((), Method::Aes128Gcm, &format!("{psk16}:{psk16}")).unwrap();
        assert_eq!(io.chain.len(), 2);
        // 链中某把长度错。
        assert!(client_chain((), Method::Aes128Gcm, &format!("{psk32}:{psk16}")).is_err());
        // server_multi：master 与 user 长度分别校验。
        assert!(server_multi((), Method::Aes128Gcm, &psk16, std::slice::from_ref(&psk16)).is_ok());
        assert!(server_multi((), Method::Aes128Gcm, &psk32, std::slice::from_ref(&psk16)).is_err());
        assert!(server_multi((), Method::Aes128Gcm, &psk16, &[psk32]).is_err());
    }

    #[test]
    fn salt_filter_zero_ttl_expires_immediately() {
        let f = SaltFilter::new(0);
        let salt = [1u8; 16];
        assert!(f.check(&salt));
        // ttl=0 时 retain 条件恒假，旧 salt 立即清理，第二次仍放行。
        assert!(f.check(&salt));
    }

    #[test]
    fn psk_hash_is_deterministic_and_16_bytes() {
        let h1 = psk_hash(b"some-psk");
        let h2 = psk_hash(b"some-psk");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 16);
        assert_ne!(h1, psk_hash(b"other-psk"));
    }
}

#[cfg(test)]
mod ss2022_algorithm_gap_tests {
    use super::*;

    #[test]
    fn method_algorithm_maps_to_correct_ring_aead() {
        // 指针身份锁定 Method → ring 静态算法的映射，防止变体错配。
        assert!(std::ptr::eq(
            Method::Aes128Gcm.algorithm(),
            &ring::aead::AES_128_GCM
        ));
        assert!(std::ptr::eq(
            Method::Aes256Gcm.algorithm(),
            &ring::aead::AES_256_GCM
        ));
        assert!(std::ptr::eq(
            Method::ChaCha20Poly1305.algorithm(),
            &ring::aead::CHACHA20_POLY1305
        ));

        // 三者均为 12 字节 nonce、16 字节 tag；密钥长度与 key_len 一致。
        for m in [
            Method::Aes128Gcm,
            Method::Aes256Gcm,
            Method::ChaCha20Poly1305,
        ] {
            let a = m.algorithm();
            assert_eq!(a.nonce_len(), 12);
            assert_eq!(a.tag_len(), 16);
            assert_eq!(a.key_len(), m.key_len());
        }
    }
}
