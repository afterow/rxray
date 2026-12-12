//! Shadowsocks 2022 的 UDP 中继（SIP022 §3.2 与 §4.1）。
//!
//! 每个包：8 字节会话 id 加 8 字节大端包 id 构成
//! 「独立头」。AES 系方法里该头用 PSK 下的裸 AES 分组密码
//! 加密，加密后头部的低 12 字节兼作 AEAD nonce，会话子密钥为
//! BLAKE3(PSK || 会话 id)。`2022-blake3-chacha20-poly1305` 则在
//! 前置 24 字节随机 nonce，直接用 PSK 下的 XChaCha20-Poly1305 加密
//! 整个 body，把会话与包 id 放在 body 里。
//! carrying the session and packet ids inside the body.

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt};
use aes::Aes128;
use aes::Aes256;
use chacha20poly1305::aead::{Aead, KeyInit as _};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::ss2022::Method;

const TYPE_CLIENT: u8 = 0;
const TYPE_SERVER: u8 = 1;
const KEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
/// 中继会话至少需要记住 60 秒。
const SESSION_IDLE: Duration = Duration::from_secs(90);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn psk_of(password: &str) -> io::Result<Vec<u8>> {
    crate::ss2022::decode_psk(password)
}

fn session_key(psk: &[u8], session_id: &[u8]) -> [u8; 32] {
    let mut km = Vec::with_capacity(psk.len() + 8);
    km.extend_from_slice(psk);
    km.extend_from_slice(session_id);
    blake3::derive_key(KEY_CONTEXT, &km)
}

fn subkey_of(psk: &[u8], session_id: &[u8], method: Method) -> LessSafeKey {
    let sub = session_key(psk, session_id);
    let alg: &'static ring::aead::Algorithm = match method {
        Method::Aes128Gcm => &AES_128_GCM,
        Method::Aes256Gcm => &AES_256_GCM,
        // XChaCha 用的是另一套构造；这条路径对它不使用。
        Method::ChaCha20Poly1305 => &AES_256_GCM,
    };
    LessSafeKey::new(UnboundKey::new(alg, &sub[..alg.key_len()]).expect("key length"))
}

fn aes_block_encrypt(psk: &[u8], block: &mut [u8; 16]) {
    if psk.len() == 16 {
        let c = Aes128::new_from_slice(psk).expect("aes128 key");
        c.encrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(
            block,
        ));
    } else {
        let c = Aes256::new_from_slice(psk).expect("aes256 key");
        c.encrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(
            block,
        ));
    }
}

fn aes_block_decrypt(psk: &[u8], block: &mut [u8; 16]) {
    if psk.len() == 16 {
        let c = Aes128::new_from_slice(psk).expect("aes128 key");
        c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(
            block,
        ));
    } else {
        let c = Aes256::new_from_slice(psk).expect("aes256 key");
        c.decrypt_block(aes::cipher::generic_array::GenericArray::from_mut_slice(
            block,
        ));
    }
}

fn xchacha(psk: &[u8]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(psk).expect("xchacha key")
}

/// 加密一个 UDP 包。`body` 是明文主头加载荷。
pub fn seal_packet(
    method: Method,
    psk: &[u8],
    session_id: [u8; 8],
    packet_id: u64,
    body: &[u8],
) -> Vec<u8> {
    match method {
        Method::ChaCha20Poly1305 => {
            let mut nonce = [0u8; 24];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
            let mut plain = Vec::with_capacity(16 + body.len());
            plain.extend_from_slice(&session_id);
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.extend_from_slice(body);
            let ct = xchacha(psk)
                .encrypt(XNonce::from_slice(&nonce), plain.as_slice())
                .expect("xchacha seal");
            let mut out = Vec::with_capacity(24 + ct.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            out
        }
        _ => {
            let mut header = [0u8; 16];
            header[..8].copy_from_slice(&session_id);
            header[8..].copy_from_slice(&packet_id.to_be_bytes());
            let plain_header = header;
            let mut enc = header;
            aes_block_encrypt(psk, &mut enc);
            let key = subkey_of(psk, &session_id, method);
            let mut buf = body.to_vec();
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key({
                    let mut n = [0u8; 12];
                    n.copy_from_slice(&plain_header[4..16]);
                    n
                }),
                Aad::empty(),
                &mut buf,
            )
            .expect("aead seal");
            let mut out = Vec::with_capacity(16 + buf.len());
            out.extend_from_slice(&enc);
            out.extend_from_slice(&buf);
            out
        }
    }
}

/// 解密一个 UDP 包为 `(session_id, packet_id, body)`。
pub fn open_packet(
    method: Method,
    psk: &[u8],
    packet: &[u8],
) -> io::Result<([u8; 8], u64, Vec<u8>)> {
    match method {
        Method::ChaCha20Poly1305 => {
            if packet.len() < 24 + 16 + 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp: short packet",
                ));
            }
            let plain = xchacha(psk)
                .decrypt(XNonce::from_slice(&packet[..24]), &packet[24..])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp: bad tag"))?;
            if plain.len() < 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp: short body",
                ));
            }
            let mut sid = [0u8; 8];
            sid.copy_from_slice(&plain[..8]);
            let pid = u64::from_be_bytes(plain[8..16].try_into().unwrap());
            Ok((sid, pid, plain[16..].to_vec()))
        }
        _ => {
            if packet.len() < 16 + 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp: short packet",
                ));
            }
            let mut header = [0u8; 16];
            header.copy_from_slice(&packet[..16]);
            aes_block_decrypt(psk, &mut header);
            let sid = {
                let mut s = [0u8; 8];
                s.copy_from_slice(&header[..8]);
                s
            };
            let pid = u64::from_be_bytes(header[8..].try_into().unwrap());
            let key = subkey_of(psk, &sid, method);
            let mut buf = packet[16..].to_vec();
            let n = {
                let mut n = [0u8; 12];
                n.copy_from_slice(&header[4..16]);
                n
            };
            let plain = key
                .open_in_place(Nonce::assume_unique_for_key(n), Aad::empty(), &mut buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp: bad tag"))?
                .to_vec();
            Ok((sid, pid, plain))
        }
    }
}

/// 官方只对 DNS 目标做 UDP 首包填充。
const DNS_PORT: u16 = 53;
/// 官方 `MaxPaddingLength`。
const MAX_PADDING_LEN: u16 = 900;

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
    match *buf.first()? {
        1 if buf.len() >= 7 => Some((
            std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
            u16::from_be_bytes([buf[5], buf[6]]),
            7,
        )),
        4 if buf.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            Some((
                std::net::Ipv6Addr::from(o).to_string(),
                u16::from_be_bytes([buf[17], buf[18]]),
                19,
            ))
        }
        3 if buf.len() >= 2 => {
            let l = buf[1] as usize;
            if buf.len() < 4 + l {
                return None;
            }
            let host = String::from_utf8(buf[2..2 + l].to_vec()).ok()?;
            Some((host, u16::from_be_bytes([buf[2 + l], buf[3 + l]]), 4 + l))
        }
        _ => None,
    }
}

/// 客户端到服务端明文：`type | ts | padlen | pad | addr | port | payload`。
///
/// 官方 `ClientUDPSession.EncodePacket` 只在**目标端口 53**（DNS）且载荷不足
/// `MaxPaddingLength`(900) 时填 `IntN(900)+1` 字节全零填充，其余情况恒为 0；
/// 服务端回包（`EncodeServerPacket`）的填充则始终为 0。
fn client_body(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let pad_len: u16 = if port == DNS_PORT && payload.len() < MAX_PADDING_LEN as usize {
        (rand::random::<u16>() % MAX_PADDING_LEN) + 1
    } else {
        0
    };
    let mut b = Vec::with_capacity(64 + pad_len as usize + payload.len());
    b.push(TYPE_CLIENT);
    b.extend_from_slice(&now_secs().to_be_bytes());
    b.extend_from_slice(&pad_len.to_be_bytes());
    b.resize(b.len() + pad_len as usize, 0);
    put_addr(&mut b, host, port);
    b.extend_from_slice(payload);
    b
}

/// 服务端到客户端明文：`type | ts | client_sid | padlen | pad | addr | port | payload`。
fn server_body(client_sid: [u8; 8], host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(72 + payload.len());
    b.push(TYPE_SERVER);
    b.extend_from_slice(&now_secs().to_be_bytes());
    b.extend_from_slice(&client_sid);
    b.extend_from_slice(&0u16.to_be_bytes());
    put_addr(&mut b, host, port);
    b.extend_from_slice(payload);
    b
}

fn parse_client_body(body: &[u8]) -> io::Result<(String, u16, Vec<u8>)> {
    if body.len() < 11 + 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: short body",
        ));
    }
    if body[0] != TYPE_CLIENT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: not client packet",
        ));
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
    if (ts as i64 - now_secs() as i64).abs() > 30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: replay",
        ));
    }
    let pad = u16::from_be_bytes([body[9], body[10]]) as usize;
    // `pad` 来自对端报文，最大 65535，而 body 可能只有十几字节。这里必须用 `get`：
    // 直接用 `&body[11 + pad..]` 遇到大 pad 会切片越界 panic —— 拿到口令的人发一个
    // 十几字节的 UDP 包就能把服务端打崩。
    let rest = body
        .get(11 + pad..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp: bad padding"))?;
    let (host, port, off) = read_addr(rest)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp: bad address"))?;
    Ok((host, port, rest[off..].to_vec()))
}

fn parse_server_body(body: &[u8]) -> io::Result<([u8; 8], String, u16, Vec<u8>)> {
    if body.len() < 19 + 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: short body",
        ));
    }
    if body[0] != TYPE_SERVER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: not server packet",
        ));
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
    if (ts as i64 - now_secs() as i64).abs() > 30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: replay",
        ));
    }
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&body[9..17]);
    let pad = u16::from_be_bytes([body[17], body[18]]) as usize;
    let rest = body
        .get(19 + pad..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp: bad padding"))?;
    let (host, port, off) = read_addr(rest)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp: bad address"))?;
    Ok((sid, host, port, rest[off..].to_vec()))
}

/// 滑动窗口重放过滤器（64 包窗口），按中继会话各自维护。
#[derive(Default)]
struct Window {
    max: u64,
    seen: u64,
    started: bool,
}

impl Window {
    /// 重复包或早于窗口的包返回 false。
    fn accept(&mut self, id: u64) -> bool {
        if !self.started {
            self.started = true;
            self.max = id;
            self.seen = 1;
            return true;
        }
        if id > self.max {
            let shift = id - self.max;
            self.seen = if shift >= 64 { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.max = id;
            return true;
        }
        let back = self.max - id;
        if back >= 64 {
            return false;
        }
        let bit = 1u64 << back;
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

struct ServerSession {
    out: Arc<UdpSocket>,
    client: Arc<std::sync::Mutex<SocketAddr>>,
    window: Window,
    last: Instant,
    /// 多用户形态下该会话首次命中的 user PSK（单用户为 None）。
    user_psk: Option<Vec<u8>>,
}

/// 多用户（EIH）UDP 的在线用户表读取器：每次解包现取一次，便于控制面热加人。
pub type SsUsersSource = Arc<dyn Fn() -> Vec<(Vec<u8>, String)> + Send + Sync>;

/// 只解 16 字节加密头（AES 方法），返回 `(session_id, packet_id, raw_header)`。
fn peek_aes_header(key: &[u8], packet: &[u8]) -> io::Result<([u8; 8], u64, [u8; 16])> {
    if packet.len() < 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: short packet",
        ));
    }
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&packet[..16]);
    aes_block_decrypt(key, &mut raw);
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&raw[..8]);
    let pid = u64::from_be_bytes(raw[8..].try_into().unwrap());
    Ok((sid, pid, raw))
}

/// 多用户入包：头与 EIH 都用 master 解（官方 `inbound_multi.go` 的 `udpMasterCipher`），
/// body 用查到的 user PSK 派生 session subkey。`known_psk` 非空时不再解 EIH（一个会话一个身份），
/// 即便该用户在控制面被删，已建立的会话仍按原 PSK 继续（官方 `sessionItem.UserPSK` 同义）。
pub fn open_packet_multi(
    method: Method,
    master: &[u8],
    users: &[(Vec<u8>, String)],
    known_psk: Option<&[u8]>,
    packet: &[u8],
) -> io::Result<([u8; 8], u64, Vec<u8>, Vec<u8>)> {
    if method == Method::ChaCha20Poly1305 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ss2022 udp: multi-user requires an aes method",
        ));
    }
    let (sid, pid, raw) = peek_aes_header(master, packet)?;
    if packet.len() < 32 + 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 udp: short packet",
        ));
    }
    let user_key = match known_psk {
        Some(k) => k.to_vec(),
        None => {
            let mut h = [0u8; 16];
            h.copy_from_slice(&packet[16..32]);
            aes_block_decrypt(master, &mut h);
            for k in 0..16 {
                h[k] ^= raw[k];
            }
            users
                .iter()
                .find(|(u, _)| crate::ss2022::psk_hash(u) == h)
                .map(|(u, _)| u.clone())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ss2022 udp: unknown EIH identity",
                    )
                })?
        }
    };
    let key = subkey_of(&user_key, &sid, method);
    let mut body = packet[32..].to_vec();
    let nonce = {
        let mut n = [0u8; 12];
        n.copy_from_slice(&raw[4..16]);
        n
    };
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut body)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp: bad tag"))?
        .to_vec();
    Ok((sid, pid, plain, user_key))
}

/// 多用户服务端入口（官方 `MultiUserInbound.processUDP`）。
pub fn serve_multi(
    listen: String,
    method: Method,
    master: &str,
    users: &[(String, String)],
    udp: Option<crate::trojan_server::UdpRouteCtx>,
) -> io::Result<()> {
    let master_psk = psk_of(master)?;
    if master_psk.len() != method.key_len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shadowsocks-2022 multi-user udp: master key length does not match the method",
        ));
    }
    let mut list = Vec::with_capacity(users.len());
    for (psk, email) in users {
        let k = psk_of(psk)?;
        if k.len() != method.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowsocks-2022 multi-user udp: user key length does not match the method",
            ));
        }
        list.push((k, email.clone()));
    }
    let list = list;
    let src: SsUsersSource = Arc::new(move || list.clone());
    let master_src = master_psk.clone();
    serve_inner(listen, method, master_psk, Some((master_src, src)), udp)
}

/// 多用户服务端入口（用户表从 `users` 现取）：控制面加人/删人后立即对 UDP 生效。
pub fn serve_multi_dynamic(
    listen: String,
    method: Method,
    master: String,
    users: SsUsersSource,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
) -> io::Result<()> {
    let master_psk = psk_of(&master)?;
    if master_psk.len() != method.key_len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shadowsocks-2022 multi-user udp: master key length does not match the method",
        ));
    }
    let src = master_psk.clone();
    serve_inner(listen, method, master_psk, Some((src, users)), udp)
}

/// 服务端：一个 UDP 监听，每个客户端会话一个对外套接字。
pub fn serve(
    listen: String,
    method: Method,
    password: String,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
) -> io::Result<()> {
    serve_inner(listen, method, psk_of(&password)?, None, udp)
}

fn serve_inner(
    listen: String,
    method: Method,
    base_psk: Vec<u8>,
    multi: Option<(Vec<u8>, SsUsersSource)>,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
) -> io::Result<()> {
    let psk = Arc::new(base_psk);
    let sock = std::net::UdpSocket::bind(&listen)?;
    sock.set_nonblocking(true)?;
    let sock = UdpSocket::from_std(sock)?;
    crate::log_udp_listening(&listen);
    // 判给 proxy 出站的固定目标：每 (会话, 目标) 一条出站通道，回包由独立任务按
    // ss2022 的 server 包格式（client_sid + 递增 pakcet id）回封。
    type FwdEntry = (
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        Arc<std::sync::Mutex<SocketAddr>>,
        Instant,
    );
    tokio::spawn(async move {
        let sock = Arc::new(sock);
        let mut sessions: HashMap<[u8; 8], ServerSession> = HashMap::new();
        let mut fwd: HashMap<([u8; 8], String, u16), FwdEntry> = HashMap::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => continue,
            };
            let (sid, pid, body, user_psk) = match &multi {
                Some((master, users)) => {
                    let known = match peek_aes_header(master, &buf[..n]) {
                        Ok((sid, _, _)) => sessions.get(&sid).and_then(|s| s.user_psk.clone()),
                        Err(_) => continue,
                    };
                    // 每包重读一次用户表：控制面加人/删人后无需重启 UDP 监听。
                    let users = users();
                    match open_packet_multi(method, master, &users, known.as_deref(), &buf[..n]) {
                        Ok((sid, pid, body, key)) => (sid, pid, body, Some(key)),
                        Err(_) => continue, // stay silent: never confirm a probe
                    }
                }
                None => match open_packet(method, psk.as_slice(), &buf[..n]) {
                    Ok((sid, pid, body)) => (sid, pid, body, None),
                    Err(_) => continue, // stay silent: never confirm a probe
                },
            };
            let (host, port, payload) = match parse_client_body(&body) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let entry = match sessions.get_mut(&sid) {
                Some(s) => s,
                None => {
                    let bind = "0.0.0.0:0";
                    let out = match std::net::UdpSocket::bind(bind) {
                        Ok(s) => {
                            crate::sockopt::apply_global_interface_socket(&s).ok();
                            s.set_nonblocking(true).ok();
                            match UdpSocket::from_std(s) {
                                Ok(u) => Arc::new(u),
                                Err(_) => continue,
                            }
                        }
                        Err(_) => continue,
                    };
                    let recv_sock = out.clone();
                    let client_sid = sid;
                    let reply_sock = sock.clone();
                    let client_addr = Arc::new(std::sync::Mutex::new(peer));
                    let client_addr2 = client_addr.clone();
                    // 多用户：该会话的回包用命中的 user PSK（官方 `sessionItem.UserPSK`）。
                    let psk = match user_psk.clone() {
                        Some(p) => Arc::new(p),
                        None => psk.clone(),
                    };
                    let mut server_sid = [0u8; 8];
                    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut server_sid);
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65536];
                        let mut counter = 0u64;
                        loop {
                            let (n, from) = match recv_sock.recv_from(&mut rbuf).await {
                                Ok(v) => v,
                                Err(_) => continue,
                            };
                            counter += 1;
                            let body = server_body(
                                client_sid,
                                &from.ip().to_string(),
                                from.port(),
                                &rbuf[..n],
                            );
                            let pkt =
                                seal_packet(method, psk.as_slice(), server_sid, counter, &body);
                            let dest = *client_addr2.lock_ok();
                            let _ = reply_sock.send_to(&pkt, dest).await;
                        }
                    });
                    sessions.insert(
                        sid,
                        ServerSession {
                            out: out.clone(),
                            client: client_addr.clone(),
                            window: Window::default(),
                            last: Instant::now(),
                            user_psk,
                        },
                    );
                    sessions.get_mut(&sid).unwrap()
                }
            };
            if !entry.window.accept(pid) {
                continue;
            }
            *entry.client.lock_ok() = peer;
            entry.last = Instant::now();
            // routing 先于直连（批次 235，与 vless/vmess/trojan/legacy ss 同一条判定链）。
            let verdict = crate::trojan_server::udp_route(
                udp.as_ref().map(|(r, _)| r.as_ref()),
                &host,
                port,
                udp.as_ref().map(|(_, t)| t.as_str()).unwrap_or(""),
            );
            let crate::trojan_server::UdpVerdict::Direct = verdict else {
                match verdict {
                    crate::trojan_server::UdpVerdict::Drop(_) => {}
                    crate::trojan_server::UdpVerdict::Forward(p) => {
                        let key = (sid, host.clone(), port);
                        if let Some((tx, dest, last)) = fwd.get_mut(&key) {
                            *dest.lock_ok() = peer;
                            *last = Instant::now();
                            let _ = tx.send(payload.clone());
                        } else {
                            let opened = tokio::time::timeout(
                                Duration::from_secs(10),
                                crate::open_udp_outbound(&p, &host, port, "", None),
                            )
                            .await;
                            let mut conn = match opened {
                                Ok(Ok(c)) => c,
                                Ok(Err(e)) => {
                                    crate::log_line(
                                        crate::LogLevel::Warning,
                                        &format!(
                                            "rxray: shadowsocks-2022 udp forward {host}:{port}: {e}"
                        ),
                                    );
                                    continue;
                                }
                                Err(_) => continue,
                            };
                            let tx = conn.sender();
                            let mut server_sid = [0u8; 8];
                            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut server_sid);
                            let reply_sock = sock.clone();
                            let dest = Arc::new(std::sync::Mutex::new(peer));
                            let dest2 = dest.clone();
                            let psk = psk.clone();
                            let host2 = host.clone();
                            let client_sid = sid;
                            let _guard = p.inflight_guard();
                            tokio::spawn(async move {
                                let _guard = _guard;
                                let mut counter = 0u64;
                                while let Some(data) = conn.recv().await {
                                    counter += 1;
                                    let body = server_body(client_sid, &host2, port, &data);
                                    let pkt = seal_packet(
                                        method,
                                        psk.as_slice(),
                                        server_sid,
                                        counter,
                                        &body,
                                    );
                                    let to = *dest2.lock_ok();
                                    let _ = reply_sock.send_to(&pkt, to).await;
                                }
                            });
                            let _ = tx.send(payload.clone());
                            fwd.insert(key, (tx, dest, Instant::now()));
                        }
                    }
                    crate::trojan_server::UdpVerdict::Direct => {}
                }
                fwd.retain(|_, (_, _, last)| last.elapsed() < SESSION_IDLE);
                sessions.retain(|_, s| s.last.elapsed() < SESSION_IDLE);
                continue;
            };
            // 与 legacy ss 一致：每个数据报都复检 finalRules。
            if let Some((host_ip, _)) = resolve_target(&host, port).await {
                if let Some(delay) = crate::finalrule::server_gate("udp", port, host_ip) {
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
            let target = format!("{host}:{port}");
            let _ = entry.out.send_to(&payload, target).await;
            // 顺带清理；会话寿命长于 60 秒下限。
            sessions.retain(|_, s| s.last.elapsed() < SESSION_IDLE);
        }
    });
    Ok(())
}

async fn resolve_target(host: &str, port: u16) -> Option<(std::net::IpAddr, u16)> {
    if let Ok(ip) = host.parse() {
        return Some((ip, port));
    }
    let addrs = tokio::net::lookup_host((host, port)).await.ok()?;
    addrs
        .into_iter()
        .next()
        .map(|a: SocketAddr| (a.ip(), a.port()))
}

/// 客户端：发一个数据报，回复经 [`Ss2022UdpClient`]
/// 安装的通道 sink 返回。
pub struct Ss2022UdpClient {
    tx: mpsc::UnboundedSender<(String, u16, Vec<u8>)>,
}

impl Ss2022UdpClient {
    pub fn send(&mut self, host: &str, port: u16, payload: &[u8]) {
        let _ = self.tx.send((host.to_string(), port, payload.to_vec()));
    }
}

/// 派生一个客户端中继会话：到服务端的 UDP 套接字、一个上行任务，以及
/// 一个把每个解密回复以 `(host, port, payload)` 返回的接收循环。
pub async fn spawn_client(
    server: String,
    method: Method,
    password: String,
    via: Option<std::net::IpAddr>,
) -> io::Result<(
    Ss2022UdpClient,
    mpsc::UnboundedReceiver<(String, u16, Vec<u8>)>,
    tokio::task::JoinHandle<()>,
)> {
    let psk = psk_of(&password)?;
    let server: SocketAddr = server
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ss2022 udp: bad server"))?;
    // `sendThrough` 固定源地址时绑它；否则按服务端族绑通配地址，由内核选源。
    let bind = match via {
        Some(ip) => SocketAddr::new(ip, 0),
        None => crate::send_through::wildcard_for(server),
    };
    let sock = std::net::UdpSocket::bind(bind)?;
    crate::sockopt::apply_global_interface_socket(&sock)?;
    sock.set_nonblocking(true)?;
    let sock = Arc::new(UdpSocket::from_std(sock)?);
    let mut session_id = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut session_id);
    let (tx, mut rx) = mpsc::unbounded_channel::<(String, u16, Vec<u8>)>();

    let up_sock = sock.clone();
    let psk2 = psk.clone();
    tokio::spawn(async move {
        let mut counter = 0u64;
        while let Some((host, port, payload)) = rx.recv().await {
            counter += 1;
            let body = client_body(&host, port, &payload);
            let pkt = seal_packet(method, &psk2, session_id, counter, &body);
            let _ = up_sock.send_to(&pkt, server).await;
        }
    });

    let (reply_tx, reply_rx) = mpsc::unbounded_channel::<(String, u16, Vec<u8>)>();
    let down_sock = sock.clone();
    let down = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut window = Window::default();
        loop {
            let (n, _) = match down_sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => continue,
            };
            let (sid, pid, body) = match open_packet(method, &psk, &buf[..n]) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if sid == session_id {
                // 服务端绝不能复用客户端的会话 id。
                continue;
            }
            if !window.accept(pid) {
                continue;
            }
            if let Ok((client_sid, host, port, payload)) = parse_server_body(&body) {
                if client_sid == session_id {
                    let _ = reply_tx.send((host, port, payload));
                }
            }
        }
    });

    Ok((Ss2022UdpClient { tx }, reply_rx, down))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_padding_is_rejected_not_panicked() {
        // `pad` 是对端写的 u16，body 只有十几字节时 `&body[11 + pad..]` 会直接切片越界
        // panic。这里把几种边界都走一遍：正常、刚好撑满、差一位、远超长度。
        let mut ok = Vec::new();
        ok.push(TYPE_CLIENT);
        ok.extend_from_slice(&now_secs().to_be_bytes());
        ok.extend_from_slice(&2u16.to_be_bytes());
        ok.extend_from_slice(&[0xaa, 0xbb]);
        ok.extend_from_slice(&[1, 1, 2, 3, 4, 0, 80]);
        ok.extend_from_slice(b"hi");
        let (host, port, payload) = parse_client_body(&ok).unwrap();
        assert_eq!(
            (host.as_str(), port, payload.as_slice()),
            ("1.2.3.4", 80, &b"hi"[..])
        );

        for pad in [u16::MAX, 4096, 100, 4, 3] {
            let mut bad = Vec::new();
            bad.push(TYPE_CLIENT);
            bad.extend_from_slice(&now_secs().to_be_bytes());
            bad.extend_from_slice(&pad.to_be_bytes());
            bad.extend_from_slice(&[0u8; 8]);
            bad.extend_from_slice(&[1, 1, 2, 3, 4, 0, 80]);
            let err = parse_client_body(&bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "pad={pad}");
        }

        // 服务端方向的明文同理：`body[19 + pad..]`。
        for pad in [u16::MAX, 4096, 100, 4, 3] {
            let mut bad = Vec::new();
            bad.push(TYPE_SERVER);
            bad.extend_from_slice(&now_secs().to_be_bytes());
            bad.extend_from_slice(&[7u8; 8]);
            bad.extend_from_slice(&pad.to_be_bytes());
            bad.extend_from_slice(&[1, 1, 2, 3, 4, 0, 80]);
            let err = parse_server_body(&bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "pad={pad}");
        }
    }

    #[test]
    fn window_rejects_replays() {
        let mut w = Window::default();
        assert!(w.accept(1));
        assert!(!w.accept(1));
        assert!(w.accept(3));
        assert!(w.accept(2));
        assert!(!w.accept(2));
    }

    #[test]
    fn aes_packet_round_trip() {
        let psk = vec![1u8; 32];
        let body = client_body("1.2.3.4", 80, b"hello");
        let pkt = seal_packet(Method::Aes256Gcm, &psk, [9u8; 8], 7, &body);
        let (sid, pid, plain) = open_packet(Method::Aes256Gcm, &psk, &pkt).unwrap();
        assert_eq!(sid, [9u8; 8]);
        assert_eq!(pid, 7);
        let (h, p, payload) = parse_client_body(&plain).unwrap();
        assert_eq!(
            (h.as_str(), p, payload.as_slice()),
            ("1.2.3.4", 80, &b"hello"[..])
        );
    }

    #[test]
    fn chacha_packet_round_trip() {
        let psk = vec![2u8; 32];
        let body = client_body("example.com", 443, b"x");
        let pkt = seal_packet(Method::ChaCha20Poly1305, &psk, [5u8; 8], 1, &body);
        let (sid, pid, plain) = open_packet(Method::ChaCha20Poly1305, &psk, &pkt).unwrap();
        assert_eq!((sid, pid), ([5u8; 8], 1));
        let (h, p, _) = parse_client_body(&plain).unwrap();
        assert_eq!((h.as_str(), p), ("example.com", 443));
    }

    /// 官方客户端 `EncodePacket` 的多用户形态（一跳 EIH）：头与 EIH 用 master 的 AES-ECB 加密，
    /// EIH 明文是 `DeriveUserPSKHash(userPSK) ^ rawHeader`；body 用 user PSK 派生的 session subkey。
    fn encode_multi(
        master: &[u8],
        user: &[u8],
        sid: [u8; 8],
        pid: u64,
        host: &str,
        port: u16,
        payload: &[u8],
        method: Method,
    ) -> Vec<u8> {
        let mut raw = [0u8; 16];
        raw[..8].copy_from_slice(&sid);
        raw[8..].copy_from_slice(&pid.to_be_bytes());
        let mut head = raw;
        aes_block_encrypt(master, &mut head);
        let mut out = head.to_vec();
        let h = crate::ss2022::psk_hash(user);
        let mut blk = [0u8; 16];
        for k in 0..16 {
            blk[k] = h[k] ^ raw[k];
        }
        aes_block_encrypt(master, &mut blk);
        out.extend_from_slice(&blk);
        let mut plain = client_body(host, port, payload);
        let key = subkey_of(user, &sid, method);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw[4..16]);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut plain,
        )
        .unwrap();
        out.extend_from_slice(&plain);
        out
    }

    #[test]
    fn batch422_multi_user_eih_decodes_to_owner() {
        let master = vec![7u8; 16];
        let u1 = vec![0xA1u8; 16];
        let u2 = vec![0xB2u8; 16];
        let users = vec![(u1, "u1".to_string()), (u2.clone(), "u2".to_string())];
        let pkt = encode_multi(
            &master,
            &u2,
            [3u8; 8],
            11,
            "10.0.0.9",
            5353,
            b"ping",
            Method::Aes128Gcm,
        );
        let (sid, pid, plain, key) =
            open_packet_multi(Method::Aes128Gcm, &master, &users, None, &pkt).unwrap();
        assert_eq!((sid, pid), ([3u8; 8], 11));
        assert_eq!(key, vec![0xB2u8; 16], "命中 u2 的 PSK");
        let (h, p, body) = parse_client_body(&plain).unwrap();
        assert_eq!(
            (h.as_str(), p, body.as_slice()),
            ("10.0.0.9", 5353, &b"ping"[..])
        );
        // 会话定身份后只解一层（不解 EIH），结果一致。
        // 已知 PSK 时不再解 EIH：即便传一个不在表里的 key，也按它解（会话粘住身份）。
        let (_, _, _, key2) =
            open_packet_multi(Method::Aes128Gcm, &master, &users, Some(&u2), &pkt).unwrap();
        assert_eq!(key2, u2);
    }

    #[test]
    fn batch422_unknown_eih_identity_is_rejected() {
        let master = vec![7u8; 16];
        let u1 = vec![0xA1u8; 16];
        let stranger = vec![0xEEu8; 16];
        let users = vec![(u1, "u1".to_string())];
        let pkt = encode_multi(
            &master,
            &stranger,
            [4u8; 8],
            1,
            "1.1.1.1",
            53,
            b"x",
            Method::Aes128Gcm,
        );
        let err = open_packet_multi(Method::Aes128Gcm, &master, &users, None, &pkt).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // 官方在配置期就拒绝 chacha 方法的多用户 UDP。
        let err =
            open_packet_multi(Method::ChaCha20Poly1305, &master, &users, None, &pkt).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn udp_client_body_pads_only_for_dns_target() {
        // 目标 53 且载荷 < 900：padlen ∈ [1, 900]，填充全零（官方 EncodePacket）。
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let b = client_body("1.1.1.1", DNS_PORT, b"abcd");
            let pad = u16::from_be_bytes([b[9], b[10]]);
            assert!((1..=MAX_PADDING_LEN).contains(&pad), "pad={pad}");
            assert!(
                b[11..11 + pad as usize].iter().all(|x| *x == 0),
                "padding 必须是全零"
            );
            // 填充之后紧跟地址：IPv4 目标 1+4+2 = 7 字节，再是载荷。
            let addr = &b[11 + pad as usize..];
            assert_eq!(&addr[..7], &[1, 1, 1, 1, 1, 0, 53]);
            assert_eq!(&addr[7..], b"abcd");
            seen.insert(pad);
        }
        assert!(seen.len() > 32, "填充长度应有随机性: {}", seen.len());

        // 非 53 端口不填充。
        let b = client_body("1.1.1.1", 80, b"abcd");
        assert_eq!(u16::from_be_bytes([b[9], b[10]]), 0);
        assert_eq!(&b[11..], &[1, 1, 1, 1, 1, 0, 80, b'a', b'b', b'c', b'd']);

        // 53 端口但载荷 >= 900 也不填充。
        let b = client_body("1.1.1.1", DNS_PORT, &vec![7u8; MAX_PADDING_LEN as usize]);
        assert_eq!(u16::from_be_bytes([b[9], b[10]]), 0);
    }

    #[test]
    fn put_read_addr_v4_v6_domain() {
        // IPv4：atyp=1 + 4 字节地址，端口大端在尾部
        let mut out = Vec::new();
        put_addr(&mut out, "192.168.1.1", 443);
        assert_eq!(out[0], 1);
        assert_eq!(&out[1..5], &[192, 168, 1, 1]);
        assert_eq!(&out[5..7], &[0x01, 0xbb]);
        assert_eq!(out.len(), 7);
        let (host, port, off) = read_addr(&out).expect("v4");
        assert_eq!((host.as_str(), port, off), ("192.168.1.1", 443, 7));

        // IPv6：atyp=4 + 16 字节，端口在尾部
        let mut out6 = Vec::new();
        put_addr(&mut out6, "2001:db8::1", 80);
        assert_eq!(out6[0], 4);
        assert_eq!(out6.len(), 19);
        let (host6, port6, off6) = read_addr(&out6).expect("v6");
        assert_eq!((host6.as_str(), port6, off6), ("2001:db8::1", 80, 19));

        // 域名：atyp=3 + 长度前缀 + 域名 + 端口
        let mut outd = Vec::new();
        put_addr(&mut outd, "example.com", 8080);
        assert_eq!(outd[0], 3);
        assert_eq!(outd[1], 11);
        assert_eq!(&outd[2..13], b"example.com");
        assert_eq!(&outd[13..15], &[0x1f, 0x90]);
        let (hostd, portd, offd) = read_addr(&outd).expect("domain");
        assert_eq!((hostd.as_str(), portd, offd), ("example.com", 8080, 15));
    }

    #[test]
    fn read_addr_rejects_malformed() {
        assert!(read_addr(&[]).is_none());
        assert!(read_addr(&[0x09]).is_none()); // 未知 atyp
                                               // v4 不足 7 字节
        assert!(read_addr(&[1, 1, 2, 3, 4, 0]).is_none());
        // v6 不足 19 字节
        assert!(read_addr(&[4, 0, 0]).is_none());
        // 域名长度前缀声明 10 但实际不足
        assert!(read_addr(&[3, 10, b'a', b'b']).is_none());
        // 域名非 UTF-8
        assert!(read_addr(&[3, 2, 0xff, 0xfe, 0, 0]).is_none());
    }

    #[test]
    fn session_key_is_deterministic_and_distinct() {
        let psk = b"0123456789abcdef";
        let sid = [1u8; 8];
        let k1 = session_key(psk, &sid);
        let k2 = session_key(psk, &sid);
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 32);
        // 不同 session_id → 不同派生密钥
        assert_ne!(k1, session_key(psk, &[2u8; 8]));
        // 不同 PSK → 不同派生密钥
        assert_ne!(k1, session_key(b"other-psk-123456", &sid));
    }

    #[test]
    fn aes_block_encrypt_decrypt_roundtrip() {
        // AES-128 路径（PSK 16 字节）
        let psk16 = [0x11u8; 16];
        let mut block = [0x42u8; 16];
        let original = block;
        aes_block_encrypt(&psk16, &mut block);
        assert_ne!(block, original);
        aes_block_decrypt(&psk16, &mut block);
        assert_eq!(block, original);

        // AES-256 路径（PSK 32 字节）
        let psk32 = [0x22u8; 32];
        let mut block2 = [0x55u8; 16];
        let original2 = block2;
        aes_block_encrypt(&psk32, &mut block2);
        assert_ne!(block2, original2);
        aes_block_decrypt(&psk32, &mut block2);
        assert_eq!(block2, original2);
    }

    #[test]
    fn parse_server_body_roundtrip_and_rejects() {
        let sid = [0xABu8; 8];
        let body = server_body(sid, "1.2.3.4", 443, b"hello");
        let (got_sid, host, port, payload) = parse_server_body(&body).expect("parse");
        assert_eq!(got_sid, sid);
        assert_eq!(host, "1.2.3.4");
        assert_eq!(port, 443);
        assert_eq!(payload, b"hello");

        // 类型字节不是 SERVER → 拒绝
        let mut bad = body.clone();
        bad[0] = TYPE_CLIENT;
        assert!(parse_server_body(&bad).is_err());
        // 过短报文
        assert!(parse_server_body(&[0u8; 5]).is_err());
    }
}
