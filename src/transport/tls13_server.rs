//! REALITY + TLS 1.3 的**服务端**实现。
//!
//! 参照 github.com/XTLS/REALITY：
//! * 不依赖任何 TLS 库解析 ClientHello；
//! * `authKey = HKDF-SHA256(ECDH(server_static_priv, client_share), salt=random[:20], info="REALITY")`；
//! * 解开 32 字节的 `session_id`（AES-256-GCM，nonce `random[20..32]`，
//!   AAD 为 session_id 置零后的 ClientHello）。能解开就说明对端
//!   掌握 REALITY 密钥 —— 之后走正常 TLS 1.3 握手，但使用**全新的**
//!   临时密钥份额（上游不会把静态密钥复用到 TLS ECDHE）；
//! * 证书的签名字段逐连接用 HMAC 生成（见 `cert.rs`）；
//! * 认证失败的对端被逐字节转发到 `dest`，于是服务端看起来
//!   就是一个普通 TLS 网站。

use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024, MlKem768};
// P-521（0x0019）ring 不支持，使用 RustCrypto p521 crate 的临时 ECDH。
use p521::ecdh::EphemeralSecret as P521EphemeralSecret;
use p521::elliptic_curve::Generate;
use p521::{PublicKey as P521PublicKey, Sec1Point as P521Sec1Point};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::cert::RealityCert;
use crate::suite::Suite;
use crate::tls13::{finished_mac, read_record, write_record, Tls13Stream, TrafficKeys};

/// 入站侧的一条 TCP mask（与出站 `wrap_tcp_mask_chain` 同一套层次规则）。
#[derive(Clone)]
pub enum InMaskStep {
    Fragment(crate::fragment_stream::FragConfig),
    Sudoku(std::sync::Arc<crate::sudoku_stream::SudokuStreamCfg>),
    /// `xmc` 需要一次性握手（MC 登录流程），握手完成后才得到明文流。
    Xmc(std::sync::Arc<crate::xmc_stream::XmcConfig>),
    /// `header-custom`：建连后先按 clients/servers 序列读应答，之后才是明文。
    HeaderCustom(std::sync::Arc<crate::hdr_custom::HdrCustomCfg>),
    /// RAW `tcpSettings.header.type=http`：读出并丢弃 HTTP 请求头（批次 259）。
    Obfs,
}

/// 把 `finalmask.tcp` 链翻成「从内往外」的包装步骤（配置第一项在最外层）。
pub fn tcp_mask_steps(chain: &[crate::config::MaskEntry]) -> Result<Vec<InMaskStep>, String> {
    let mut out = Vec::new();
    for entry in chain.iter().rev() {
        match entry.kind.as_str() {
            "fragment" => out.push(InMaskStep::Fragment(
                crate::fragment_stream::FragConfig::from_settings(entry.settings.as_ref())?,
            )),
            "sudoku" => {
                let mask = crate::sudoku::SudokuMask::from_settings(entry.settings.as_ref())?;
                out.push(InMaskStep::Sudoku(std::sync::Arc::new(
                    crate::sudoku_stream::SudokuStreamCfg {
                        tables: mask.tables_cached()?,
                        padding: mask.padding(),
                        client: false,
                    },
                )));
            }
            "xmc" => {
                let cfg = crate::xmc_conf::from_settings(entry.settings.as_ref())?;
                out.push(InMaskStep::Xmc(std::sync::Arc::new(cfg)));
            }
            "header-custom" => {
                let cfg = crate::hdr_custom_conf::from_settings(entry.settings.as_ref())?;
                out.push(InMaskStep::HeaderCustom(std::sync::Arc::new(cfg)));
            }
            _ => {}
        }
    }
    Ok(out)
}

pub struct RealityServerParams {
    pub private_key: StaticSecret,
    pub short_ids: Vec<Vec<u8>>,
    pub server_names: Vec<String>,
    pub dest: String,
    pub max_time_diff_secs: u64,
    pub cert: Arc<RealityCert>,
    /// `security: "tls"`：返回这条配置好的证书链，而不是
    /// REALITY 伪装证书，并跳过 REALITY 认证。
    pub tls_cert: Option<Arc<crate::tls_cert::ServerCert>>,
    /// 置位时传输是 `network: "ws"`：REALITY 握手后转 Upgrade。
    pub ws: Option<crate::ws::WsConfig>,
    /// `security: "none"`：纯 TCP（ws 传输的测试台用）。
    pub plain: bool,
    /// `network: "httpupgrade"` 时是 path（官方 `httpupgradeSettings.path`，默认 `/`）。
    pub httpupgrade: Option<String>,
    /// `network: "xhttp"`：在同一套接字上做 HTTP/2 流复用。
    pub xhttp: bool,
    /// XHTTP 使用的 HTTP/2 分帧（传输跑在 REALITY/TLS 上时启用）。
    pub xhttp_h2: bool,
    /// `network: "grpc"`：HTTP/2 上的 gRPC 双向流。
    pub grpc: Option<String>,
    /// `streamSettings.finalmask.tcp` 的整条链（配置第一项在最外层）。
    pub tcp_masks: Vec<InMaskStep>,
    /// RAW `tcpSettings.header.type=http`：入站先剥掉客户端写的 HTTP 请求头。
    pub http_obfs: bool,
    /// `sockopt.trustedXForwardedFor`：ws / httpupgrade / splithttp 入站握手时用它判定是否
    /// 采信 `X-Forwarded-For`（官方 `common/protocol/http.ApplyTrustedXForwardedFor`）。
    pub trusted_xff: Vec<String>,
    /// `tlsSettings.alpn`：服务端偏好列表。协商出的协议是这里
    /// 第一个客户端也提供过的条目，fallback 的 `alpn` 规则
    /// 同样按它匹配。
    pub alpn: Vec<String>,
    /// `tlsSettings.curvePreferences` 解析后的服务端偏好组 ID（IANA 命名组）。
    /// 仅普通 `security: "tls"` 入站（`tls_cert=Some`）在 ECDHE 选组时生效；
    /// REALITY 认证路径固定 X25519/MLKEM（静态 ECDH 参与 authKey），忽略本字段。
    /// 空列表表示不覆盖默认顺序（X25519MLKEM768 优先、X25519 兜底）。
    pub curve_groups: Vec<u16>,
}

pub enum Accepted {
    /// 对端认证通过：已建立的 TLS 1.3 流。
    Proxy(Tls13Stream),
    /// 对端 REALITY 认证失败，已被透明转发到 `dest`。
    Fallback,
}

struct ClientHello {
    raw: Vec<u8>,
    random: [u8; 32],
    session_id: [u8; 32],
    sni: Option<String>,
    /// 客户端提供的所有协议，按客户端顺序。
    alpn: Option<Vec<Vec<u8>>>,
    cipher_suites: Vec<u16>,
    x25519_share: Option<[u8; 32]>,
    /// 客户端在 key_share(ext 51) 里提供的 P-256 未压缩点（65 字节，0x04 开头）。
    p256_share: Option<[u8; 65]>,
    /// 客户端在 key_share(ext 51) 里提供的 P-384 未压缩点（97 字节，0x04 开头）。
    p384_share: Option<[u8; 97]>,
    /// 客户端在 key_share(ext 51) 里提供的 P-521 未压缩点（133 字节，0x04 开头）。
    p521_share: Option<[u8; 133]>,
    /// X25519MLKEM768（0x11ec）整段份额：ML-KEM ek || X25519 公钥。
    mlkem_share: Option<Vec<u8>>,
    /// SecP256r1MLKEM768（0x11eb）整段份额：ML-KEM ek(1184) || P-256 点(65)。
    p256_mlkem_share: Option<Vec<u8>>,
    /// SecP384r1MLKEM1024（0x11ed）整段份额：ML-KEM1024 ek(1568) || P-384 点(97)。
    p384_mlkem_share: Option<Vec<u8>>,
}

fn parse_client_hello(raw: &[u8]) -> io::Result<ClientHello> {
    if raw.len() < 43 || raw[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reality: bad client hello",
        ));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&raw[6..38]);
    let sid_len = raw[38] as usize;
    if sid_len != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reality: session_id must be 32 bytes",
        ));
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&raw[39..71]);

    let mut off = 71;
    if off + 2 > raw.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reality: truncated hello",
        ));
    }
    let cs_len = u16::from_be_bytes([raw[off], raw[off + 1]]) as usize;
    off += 2;
    if off + cs_len + 1 > raw.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reality: truncated ciphers",
        ));
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for c in raw[off..off + cs_len].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes([c[0], c[1]]));
    }
    off += cs_len;
    let comp_len = raw[off] as usize;
    off += 1 + comp_len;
    if off + 2 > raw.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reality: no extensions",
        ));
    }
    let ext_total = u16::from_be_bytes([raw[off], raw[off + 1]]) as usize;
    off += 2;
    let end = (off + ext_total).min(raw.len());

    let mut sni = None;
    let mut alpn = None;
    let mut share = None;
    let mut p256: Option<[u8; 65]> = None;
    let mut p384: Option<[u8; 97]> = None;
    let mut p521: Option<[u8; 133]> = None;
    let mut mlkem: Option<Vec<u8>> = None;
    let mut p256_mlkem: Option<Vec<u8>> = None;
    let mut p384_mlkem: Option<Vec<u8>> = None;

    while off + 4 <= end {
        let et = u16::from_be_bytes([raw[off], raw[off + 1]]);
        let el = u16::from_be_bytes([raw[off + 2], raw[off + 3]]) as usize;
        off += 4;
        if off + el > end {
            break;
        }
        let body = &raw[off..off + el];
        match et {
            0 => {
                if body.len() >= 5 {
                    let n = u16::from_be_bytes([body[3], body[4]]) as usize;
                    if 5 + n <= body.len() {
                        sni = Some(String::from_utf8_lossy(&body[5..5 + n]).into_owned());
                    }
                }
            }
            16 => {
                // ALPN：2 字节列表长度，其后每项为（1 字节长度 + 协议）
                if body.len() >= 2 {
                    let total = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let end2 = (2 + total).min(body.len());
                    let mut p = 2usize;
                    let mut protos = Vec::new();
                    while p < end2 {
                        let n = body[p] as usize;
                        p += 1;
                        if p + n > end2 {
                            break;
                        }
                        protos.push(body[p..p + n].to_vec());
                        p += n;
                    }
                    if !protos.is_empty() {
                        alpn = Some(protos);
                    }
                }
            }
            51 => {
                // key_share：2 字节的客户端列表长度，其后是各项
                let mut p = 2usize;
                while p + 4 <= body.len() {
                    let group = u16::from_be_bytes([body[p], body[p + 1]]);
                    let kl = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
                    p += 4;
                    if p + kl > body.len() {
                        break;
                    }
                    if group == 0x001d && kl == 32 && share.is_none() {
                        let mut s = [0u8; 32];
                        s.copy_from_slice(&body[p..p + 32]);
                        share = Some(s);
                    }
                    if group == 0x0017 && kl == 65 && p256.is_none() {
                        let mut s = [0u8; 65];
                        s.copy_from_slice(&body[p..p + 65]);
                        p256 = Some(s);
                    }
                    if group == 0x0018 && kl == 97 && p384.is_none() {
                        let mut s = [0u8; 97];
                        s.copy_from_slice(&body[p..p + 97]);
                        p384 = Some(s);
                    }
                    if group == 0x0019 && kl == 133 && p521.is_none() {
                        let mut s = [0u8; 133];
                        s.copy_from_slice(&body[p..p + 133]);
                        p521 = Some(s);
                    }
                    if group == 0x11ec && mlkem.is_none() && kl >= 32 {
                        mlkem = Some(body[p..p + kl].to_vec());
                    }
                    if group == 0x11eb && p256_mlkem.is_none() && kl >= 65 {
                        p256_mlkem = Some(body[p..p + kl].to_vec());
                    }
                    if group == 0x11ed && p384_mlkem.is_none() && kl >= 97 {
                        p384_mlkem = Some(body[p..p + kl].to_vec());
                    }
                    p += kl;
                }
            }
            _ => {}
        }
        off += el;
    }

    Ok(ClientHello {
        raw: raw.to_vec(),
        random,
        session_id,
        sni,
        alpn,
        cipher_suites,
        x25519_share: share,
        p256_share: p256,
        p384_share: p384,
        p521_share: p521,
        mlkem_share: mlkem,
        p256_mlkem_share: p256_mlkem,
        p384_mlkem_share: p384_mlkem,
    })
}

/// 解开 REALITY `session_id` 的结果。
struct RealityAuth {
    auth_key: [u8; 32],
}

fn try_reality_auth(
    hello: &ClientHello,
    params: &RealityServerParams,
    client_pub: [u8; 32],
) -> Option<RealityAuth> {
    let shared = params
        .private_key
        .diffie_hellman(&PublicKey::from(client_pub));

    let hk = Hkdf::<Sha256>::new(Some(&hello.random[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key).ok()?;

    let mut zeroed = hello.raw.clone();
    zeroed[39..71].fill(0);

    let cipher = Aes256Gcm::new_from_slice(&auth_key).ok()?;
    let plain = cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&hello.random[20..32]),
            Payload {
                msg: &hello.session_id[..],
                aad: &zeroed,
            },
        )
        .ok()?;
    if plain.len() != 16 {
        return None;
    }

    // 版本仅作参考，上游真正校验的是时间戳和 shortId。
    let ts = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) as u64;
    if params.max_time_diff_secs > 0 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if now.abs_diff(ts) > params.max_time_diff_secs {
            return None;
        }
    }

    let sid = &plain[8..16];
    if !params.short_ids.is_empty() {
        let matched = params.short_ids.iter().any(|cfg| {
            cfg.len() <= 8
                && cfg.len() == sid.iter().take_while(|b| **b != 0).count()
                && sid[..cfg.len()] == cfg[..]
        });
        if !matched {
            return None;
        }
    }

    Some(RealityAuth { auth_key })
}

fn hs_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// 服务端从客户端 key_share 中选出的密钥交换组。
struct SelectedGroup<'a> {
    group: u16,
    /// 客户端该组的原始公钥份额（X25519 32B / P-256 65B / 混合组整段）。
    client_share: &'a [u8],
}

/// 取客户端在某个组上的 key_share 字节。
fn client_share_for(hello: &ClientHello, group: u16) -> Option<&[u8]> {
    match group {
        0x0017 => hello.p256_share.as_ref().map(|s| s.as_slice()),
        0x0018 => hello.p384_share.as_ref().map(|s| s.as_slice()),
        0x0019 => hello.p521_share.as_ref().map(|s| s.as_slice()),
        0x001d => hello.x25519_share.as_ref().map(|s| s.as_slice()),
        0x11ec => hello.mlkem_share.as_deref(),
        0x11eb => hello.p256_mlkem_share.as_deref(),
        0x11ed => hello.p384_mlkem_share.as_deref(),
        _ => None,
    }
}

/// 按服务端偏好与客户端实际提供的 key_share 选组。
///
/// - `server_pref` 非空（普通 tls 显式配置 `curvePreferences`）：严格按服务端顺序，
///   选第一个客户端也给了对应 key_share 的组；无交集返回 `None`（握手失败）。
/// - `server_pref` 为空（默认）：保持历史行为——客户端给了 X25519MLKEM768 就优先
///   混合组，否则用独立 X25519 份额；两者都没有返回 `None`。
///
/// 只依据 key_share（ext 51）而非 supported_groups（ext 10）：TLS 1.3 实际 ECDHE
/// 必须用 key_share 里的份额，主流客户端的 key_share 已覆盖其首选组。
fn select_server_group<'a>(
    server_pref: &[u16],
    hello: &'a ClientHello,
) -> Option<SelectedGroup<'a>> {
    if !server_pref.is_empty() {
        for &group in server_pref {
            if let Some(share) = client_share_for(hello, group) {
                return Some(SelectedGroup {
                    group,
                    client_share: share,
                });
            }
        }
        return None;
    }
    // 默认：ML-KEM 混合优先，其次独立 X25519。
    if let Some(share) = hello.mlkem_share.as_deref() {
        return Some(SelectedGroup {
            group: 0x11ec,
            client_share: share,
        });
    }
    if let Some(share) = hello.x25519_share.as_ref().map(|s| s.as_slice()) {
        return Some(SelectedGroup {
            group: 0x001d,
            client_share: share,
        });
    }
    None
}

fn build_server_hello(hello: &ClientHello, suite: Suite, group: u16, share: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(150);
    body.extend_from_slice(&[3, 3]);
    let mut random = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&hello.session_id);
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0);

    let mut ext = Vec::new();
    // supported_versions
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.extend_from_slice(&0x0304u16.to_be_bytes());
    // key_share
    ext.extend_from_slice(&51u16.to_be_bytes());
    ext.extend_from_slice(&((4 + share.len()) as u16).to_be_bytes());
    ext.extend_from_slice(&group.to_be_bytes());
    ext.extend_from_slice(&(share.len() as u16).to_be_bytes());
    ext.extend_from_slice(share);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    hs_message(2, &body)
}

/// 服务端偏好优先的 ALPN 协商，对应 Go 的 `negotiateALPN`：服务端
/// 配置列表里第一个客户端也提供了的协议胜出。
/// 没有服务端列表时回显客户端的第一个协议（历史
/// 行为）；交集为空时不发 ALPN 扩展而不是报致命
/// 告警，这样不带 ALPN 的普通 TLS 客户端仍能正常工作。
fn negotiate_alpn(server_alpn: &[String], client: Option<&Vec<Vec<u8>>>) -> Option<String> {
    let client = client?;
    if client.is_empty() {
        return None;
    }
    if server_alpn.is_empty() {
        return Some(String::from_utf8_lossy(&client[0]).into_owned());
    }
    for srv in server_alpn {
        if client.iter().any(|c| c.as_slice() == srv.as_bytes()) {
            return Some(srv.clone());
        }
    }
    None
}

fn build_encrypted_extensions(proto: Option<&str>) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(proto) = proto {
        let mut body = Vec::new();
        body.extend_from_slice(&((proto.len() + 1) as u16).to_be_bytes());
        body.push(proto.len() as u8);
        body.extend_from_slice(proto.as_bytes());
        ext.extend_from_slice(&16u16.to_be_bytes());
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&body);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    hs_message(8, &body)
}

fn build_certificate(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut entries = Vec::new();
    for der in chain {
        // 每项：`uint24 cert_data_len || DER || uint16 extensions_len`。
        entries.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
        entries.extend_from_slice(der);
        entries.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut body = Vec::new();
    body.push(0); // certificate_request_context
    body.extend_from_slice(&(entries.len() as u32).to_be_bytes()[1..]);
    body.extend_from_slice(&entries);
    hs_message(11, &body)
}

fn build_certificate_verify(
    reality: Option<&RealityCert>,
    tls_cert: Option<&crate::tls_cert::ServerCert>,
    suite: Suite,
    transcript: &[u8],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(64 + 33 + 1 + 32);
    signed.extend_from_slice(&[0x20u8; 64]);
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&suite.transcript_hash(transcript));

    let (scheme, sig) = match (reality, tls_cert) {
        (_, Some(c)) => c.sign(&signed).unwrap_or((0x0807, Vec::new())),
        (Some(r), None) => (0x0807u16, r.sign_transcript(&signed)),
        (None, None) => (0x0807u16, Vec::new()),
    };
    let mut body = Vec::new();
    body.extend_from_slice(&scheme.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(&sig);
    hs_message(15, &body)
}

fn finished(kind: u8, suite: Suite, secret: &[u8], transcript: &[u8]) -> Vec<u8> {
    let th = suite.transcript_hash(transcript);
    let tag = finished_mac(suite, secret, &th);
    let mut body = Vec::new();
    body.extend_from_slice(&tag);
    hs_message(kind, &body)
}

/// 把连接接到 `dest`，并重放已经读掉的字节。
async fn fallback<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    dest: &str,
    replayed: &[u8],
) -> io::Result<()> {
    let mut target = TcpStream::connect(dest).await?;
    target.write_all(replayed).await?;
    target.flush().await?;
    let _ = crate::app::stream::copy_both(&mut client, &mut target).await;
    Ok(())
}

/// 把首条 record 的 body 与后续 record 拼成完整的 handshake 消息。
///
/// 返回 `None` 表示无法重组（读到非 handshake record、长度越界、EOF 等），调用方应
/// 把已读到的字节（`replayed` 会被原地追加）原样转发给 fallback。
async fn assemble_hello_across_records<R: AsyncRead + Unpin>(
    stream: &mut R,
    mut hello_body: Vec<u8>,
    replayed: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    let mut records = 1usize;
    loop {
        if hello_body.len() >= 4 {
            let need =
                4 + u32::from_be_bytes([0, hello_body[1], hello_body[2], hello_body[3]]) as usize;
            if hello_body.len() >= need {
                hello_body.truncate(need);
                return Some(hello_body);
            }
            if need > crate::tls13::MAX_PLAIN + 512 {
                return None;
            }
        }
        if records > 4096 {
            return None;
        }
        let mut h2 = [0u8; 5];
        stream.read_exact(&mut h2).await.ok()?;
        if h2[0] != 22 || h2[1] != 0x03 {
            return None;
        }
        let l2 = u16::from_be_bytes([h2[3], h2[4]]) as usize;
        if l2 == 0 || l2 > crate::tls13::MAX_PLAIN + 512 {
            return None;
        }
        let mut b2 = vec![0u8; l2];
        stream.read_exact(&mut b2).await.ok()?;
        replayed.extend_from_slice(&h2);
        replayed.extend_from_slice(&b2);
        hello_body.extend_from_slice(&b2);
        records += 1;
    }
}

/// 入站链的载体：每包一层就把上一层装箱，层的数量由配置决定。
pub type MaskedStream = Box<dyn AsyncReadWrite + Send>;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// 入站连接的地址对，供 `header-custom` 的 `local_*` / `remote_*` 元数据使用。
#[derive(Clone, Copy, Default)]
pub struct MaskAddrs {
    pub local: Option<std::net::SocketAddr>,
    pub remote: Option<std::net::SocketAddr>,
}

pub async fn accept<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    params: &RealityServerParams,
) -> io::Result<Accepted> {
    accept_with_addrs(stream, params, MaskAddrs::default()).await
}

/// `finalmask.tcp` 服务端链：官方在 TCP 层包好整条链（`WrapConnServer`），
/// 裸 TCP 入站（`security: none`）同样生效——官方 xmc/sudoku/fragment 都能在
/// 不带 TLS 的入站上互通，所以链的施加点必须独立于 TLS 握手。
/// 服务端的 `fragment` 同样是**写侧分片**（`Splice()` 只关掉 splice 优化，Write 逻辑一致），
/// `sudoku` 则是 classic 读 / packed 写。
pub async fn apply_in_tcp_masks<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    steps: &[InMaskStep],
    addrs: MaskAddrs,
) -> io::Result<MaskedStream> {
    let mut stream: MaskedStream = Box::new(stream);
    for step in steps.iter() {
        stream = match step {
            InMaskStep::Fragment(cfg) => Box::new(crate::fragment_stream::FragStream::new(
                stream,
                Some(cfg.clone()),
            )),
            InMaskStep::Sudoku(cfg) => {
                Box::new(crate::sudoku_stream::SudokuStream::new(stream, cfg))
            }
            InMaskStep::Xmc(cfg) => {
                let conn = crate::xmc_stream::accept(stream, cfg).await.map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("minecraft finalmask: {e}"),
                    )
                })?;
                Box::new(conn)
            }
            InMaskStep::Obfs => {
                let mut ob = crate::raw_http_obfs::HttpObfsStream::new(stream, false);
                ob.strip_head().await?;
                Box::new(ob)
            }
            InMaskStep::HeaderCustom(cfg) => {
                let mut ctx = crate::hdr_custom::Ctx::new();
                // 官方 `tcpCustomServerConn.Handshake` 用 `newEvalContextWithAddrs(c.LocalAddr(),
                // c.RemoteAddr())`，并在同一对地址的 state 里缓存 5s 内抓到的变量。
                let key = crate::hdr_custom::state_key(addrs.local, addrs.remote);
                if let Some(vars) = crate::hdr_custom::state_get(&key) {
                    ctx.vars.extend(vars);
                }
                crate::hdr_custom::load_metadata(&mut ctx, addrs.local, addrs.remote);
                crate::hdr_custom::server_handshake(&mut stream, cfg.as_ref(), &mut ctx)
                    .await
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("header-custom finalmask: {e}"),
                        )
                    })?;
                crate::hdr_custom::state_set(&key, ctx.vars.clone());
                stream
            }
        };
    }
    Ok(stream)
}

pub async fn accept_with_addrs<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    params: &RealityServerParams,
    addrs: MaskAddrs,
) -> io::Result<Accepted> {
    let mut stream = apply_in_tcp_masks(stream, &params.tcp_masks, addrs).await?;
    // ---- 记录 1：ClientHello（明文握手）---------------------------
    // 任何不是 TLS 握手的内容（比如扫描器发来的普通 HTTP 请求）
    // 都原样转发给 `dest`，端口因此保持伪装行为。
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 22 || hdr[1] != 0x03 {
        fallback(stream, &params.dest, &hdr).await?;
        return Ok(Accepted::Fallback);
    }

    let record_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if record_len > crate::tls13::MAX_PLAIN + 512 {
        fallback(stream, &params.dest, &hdr).await?;
        return Ok(Accepted::Fallback);
    }
    let mut body = vec![0u8; record_len];
    stream.read_exact(&mut body).await?;

    let mut replayed = Vec::with_capacity(body.len() + 5);
    replayed.extend_from_slice(&hdr);
    replayed.extend_from_slice(&body);

    // `finalmask.tcp.fragment`（官方 `packets: "tlshello"`）会把 ClientHello 切成多条
    // TLS record 写出，每条 record 只带一段 handshake 字节。TLS 允许 handshake 消息跨
    // record 边界，所以这里按 handshake 头里的 3 字节长度继续读后续 record，直到拼满。
    let hello_body = match assemble_hello_across_records(&mut stream, body, &mut replayed).await {
        Some(b) => b,
        None => {
            fallback(stream, &params.dest, &replayed).await?;
            return Ok(Accepted::Fallback);
        }
    };

    let hello = match parse_client_hello(&hello_body) {
        Ok(h) => h,
        Err(_) => {
            fallback(stream, &params.dest, &replayed).await?;
            return Ok(Accepted::Fallback);
        }
    };

    // 客户端的 X25519 公钥，可能是独立份额，也可能是
    // X25519MLKEM768 份额的尾部（上游就是这么做的）。
    let client_x25519: Option<[u8; 32]> = hello.x25519_share.or_else(|| {
        hello.mlkem_share.as_ref().and_then(|m| {
            if m.len() < 32 {
                return None;
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&m[m.len() - 32..]);
            Some(k)
        })
    });

    // 普通 TLS（`security: "tls"`）没有 REALITY 会话握手：任何
    // 发出合法 ClientHello 的客户端都会拿到配置好的证书。
    let auth = if params.tls_cert.is_some() {
        RealityAuth {
            auth_key: [0u8; 32],
        }
    } else {
        match client_x25519.and_then(|k| try_reality_auth(&hello, params, k)) {
            Some(a) => a,
            None => {
                fallback(stream, &params.dest, &replayed).await?;
                return Ok(Accepted::Fallback);
            }
        }
    };

    if params.tls_cert.is_none() && !params.server_names.is_empty() {
        let sni_ok = hello
            .sni
            .as_deref()
            .map(|s| params.server_names.iter().any(|n| n == s))
            .unwrap_or(false);
        if !sni_ok {
            fallback(stream, &params.dest, &replayed).await?;
            return Ok(Accepted::Fallback);
        }
    }

    // ---- TLS 1.3 握手 -----------------------------------------------------
    // 服务端偏好顺序，与客户端提供的取交集
    // （与 Go 的 crypto/tls 行为一致）。`RXRAY_SUITE=1302` 可钉住单个套件 ——
    // 仅测试用的开关，便于逐套件验证互通。
    let forced = std::env::var("RXRAY_SUITE").ok().and_then(|v| {
        u16::from_str_radix(v.trim_start_matches("0x"), 16)
            .ok()
            .and_then(Suite::from_id)
    });
    let order: Vec<Suite> = match forced {
        Some(s) => vec![s],
        None => Suite::SERVER_ORDER.to_vec(),
    };
    let suite = order
        .into_iter()
        .find(|s| hello.cipher_suites.contains(&s.id()))
        .ok_or_else(|| io::Error::other("reality: no shared TLS 1.3 cipher suite"))?;
    // 仅普通 `security: "tls"` 入站应用 curvePreferences；REALITY 认证路径固定
    // X25519/MLKEM（client_x25519 已在上面用于 try_reality_auth）。
    let server_pref: &[u16] = if params.tls_cert.is_some() {
        &params.curve_groups
    } else {
        &[]
    };
    let selected = select_server_group(server_pref, &hello).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "reality: no mutually supported key share group",
        )
    })?;

    // X25519 临时密钥：0x001d 与 0x11ec 混合组都要用；P-256 分支不用它。
    let eph = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph);

    // Chrome/uTLS 会提供**两个不同的** X25519 公钥：一个独立的 `x25519` 份额，
    // 另一个藏在 X25519MLKEM768 份额里。选中混合组时，
    // ECDHE 必须用混合份额里的那个公钥；用独立的那个
    // 会得到不同的 `shared`，对端报 `bad record MAC`。
    let hybrid_pub: Option<[u8; 32]> = hello.mlkem_share.as_ref().and_then(|m| {
        if m.len() < 32 {
            return None;
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&m[m.len() - 32..]);
        Some(k)
    });
    let x25519_shared = client_x25519.map(|k| eph.diffie_hellman(&PublicKey::from(k)));

    let (share_group, share_out, shared): (u16, Vec<u8>, Vec<u8>) = match selected.group {
        // P-256：服务端生成 ring 临时密钥，ServerHello 回 65 字节未压缩点，
        // 与客户端 P-256 份额做 ECDH（输出 32 字节，复用后续 HKDF 流程）。
        0x0017 => {
            let rng = ring::rand::SystemRandom::new();
            let srv_priv =
                ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
                    .map_err(|_| io::Error::other("reality: generate p-256 key failed"))?;
            let srv_pub = srv_priv
                .compute_public_key()
                .map_err(|_| io::Error::other("reality: p-256 public key failed"))?;
            let peer_pub = ring::agreement::UnparsedPublicKey::new(
                &ring::agreement::ECDH_P256,
                selected.client_share.to_vec(),
            );
            let shared =
                ring::agreement::agree_ephemeral(srv_priv, &peer_pub, |secret| secret.to_vec())
                    .map_err(|_| io::Error::other("reality: p-256 ECDH agreement failed"))?;
            (0x0017, srv_pub.as_ref().to_vec(), shared)
        }
        // P-384：与 P-256 同构，ring ECDH_P384，ServerHello 回 97 字节未压缩点，
        // ECDH 输出 48 字节（复用后续 HKDF 流程，secret 长度可变）。
        0x0018 => {
            let rng = ring::rand::SystemRandom::new();
            let srv_priv =
                ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P384, &rng)
                    .map_err(|_| io::Error::other("reality: generate p-384 key failed"))?;
            let srv_pub = srv_priv
                .compute_public_key()
                .map_err(|_| io::Error::other("reality: p-384 public key failed"))?;
            let peer_pub = ring::agreement::UnparsedPublicKey::new(
                &ring::agreement::ECDH_P384,
                selected.client_share.to_vec(),
            );
            let shared =
                ring::agreement::agree_ephemeral(srv_priv, &peer_pub, |secret| secret.to_vec())
                    .map_err(|_| io::Error::other("reality: p-384 ECDH agreement failed"))?;
            (0x0018, srv_pub.as_ref().to_vec(), shared)
        }
        // X25519MLKEM768 混合组：ML-KEM 封装 + 尾部 X25519 ECDHE。
        0x11ec => {
            use ml_kem::kem::Encapsulate;
            let ml = selected.client_share;
            let ek_len = ml.len().checked_sub(32).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "reality: short mlkem share")
            })?;
            type Ek = <MlKem768 as KemCore>::EncapsulationKey;
            let enc = ml_kem::Encoded::<Ek>::try_from(&ml[..ek_len]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "reality: bad mlkem key")
            })?;
            let ek = Ek::from_bytes(&enc);
            let (ct, ss) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| io::Error::other("reality: mlkem encapsulate"))?;
            let mut share_out = Vec::with_capacity(ct.len() + 32);
            share_out.extend_from_slice(&ct[..]);
            share_out.extend_from_slice(eph_pub.as_bytes());
            let ecdhe = hybrid_pub
                .map(|k| eph.diffie_hellman(&PublicKey::from(k)))
                .or(x25519_shared)
                .ok_or_else(|| {
                    io::Error::other("reality: missing x25519 share for hybrid group")
                })?;
            let mut shared = Vec::with_capacity(64);
            shared.extend_from_slice(&ss[..]);
            shared.extend_from_slice(ecdhe.as_bytes());
            (0x11ec, share_out, shared)
        }
        // SecP256r1MLKEM768 混合组（0x11eb）：ML-KEM768 封装 + 尾部 P-256 ECDHE。
        // 与 0x11ec 同构，仅把尾部 X25519（32B）换成 P-256 未压缩点（65B）。
        0x11eb => {
            use ml_kem::kem::Encapsulate;
            let ml = selected.client_share;
            let ek_len = ml.len().checked_sub(65).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reality: short secp256r1mlkem share",
                )
            })?;
            type Ek = <MlKem768 as KemCore>::EncapsulationKey;
            let enc = ml_kem::Encoded::<Ek>::try_from(&ml[..ek_len]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "reality: bad mlkem key")
            })?;
            let ek = Ek::from_bytes(&enc);
            let (ct, ss) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| io::Error::other("reality: mlkem encapsulate"))?;
            // 服务端 P-256 临时密钥，ServerHello 回 65B 未压缩点。
            let rng = ring::rand::SystemRandom::new();
            let srv_priv =
                ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
                    .map_err(|_| io::Error::other("reality: generate p-256 key failed"))?;
            let srv_pub = srv_priv
                .compute_public_key()
                .map_err(|_| io::Error::other("reality: p-256 public key failed"))?;
            let peer_p256 = ring::agreement::UnparsedPublicKey::new(
                &ring::agreement::ECDH_P256,
                ml[ek_len..].to_vec(),
            );
            let p256_shared =
                ring::agreement::agree_ephemeral(srv_priv, &peer_p256, |secret| secret.to_vec())
                    .map_err(|_| io::Error::other("reality: p-256 ECDH agreement failed"))?;
            let mut share_out = Vec::with_capacity(ct.len() + 65);
            share_out.extend_from_slice(&ct[..]);
            share_out.extend_from_slice(srv_pub.as_ref());
            let mut shared = Vec::with_capacity(64);
            shared.extend_from_slice(&ss[..]);
            shared.extend_from_slice(&p256_shared);
            (0x11eb, share_out, shared)
        }
        // SecP384r1MLKEM1024 混合组（0x11ed）：ML-KEM1024 封装 + 尾部 P-384 ECDHE。
        // 与 0x11eb 同构，仅 ML-KEM 参数集换成 1024（ek/ct 1568B）、尾部换成 P-384 点（97B，输出 48B）。
        0x11ed => {
            use ml_kem::kem::Encapsulate;
            let ml = selected.client_share;
            let ek_len = ml.len().checked_sub(97).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reality: short secp384r1mlkem share",
                )
            })?;
            type Ek1024 = <MlKem1024 as KemCore>::EncapsulationKey;
            let enc = ml_kem::Encoded::<Ek1024>::try_from(&ml[..ek_len]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "reality: bad mlkem1024 key")
            })?;
            let ek = Ek1024::from_bytes(&enc);
            let (ct, ss) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| io::Error::other("reality: mlkem1024 encapsulate"))?;
            // 服务端 P-384 临时密钥，ServerHello 回 97B 未压缩点。
            let rng = ring::rand::SystemRandom::new();
            let srv_priv =
                ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P384, &rng)
                    .map_err(|_| io::Error::other("reality: generate p-384 key failed"))?;
            let srv_pub = srv_priv
                .compute_public_key()
                .map_err(|_| io::Error::other("reality: p-384 public key failed"))?;
            let peer_p384 = ring::agreement::UnparsedPublicKey::new(
                &ring::agreement::ECDH_P384,
                ml[ek_len..].to_vec(),
            );
            let p384_shared =
                ring::agreement::agree_ephemeral(srv_priv, &peer_p384, |secret| secret.to_vec())
                    .map_err(|_| io::Error::other("reality: p-384 ECDH agreement failed"))?;
            let mut share_out = Vec::with_capacity(ct.len() + 97);
            share_out.extend_from_slice(&ct[..]);
            share_out.extend_from_slice(srv_pub.as_ref());
            let mut shared = Vec::with_capacity(80);
            shared.extend_from_slice(&ss[..]);
            shared.extend_from_slice(&p384_shared);
            (0x11ed, share_out, shared)
        }
        // 纯 P-521（0x0019）：p521 crate ECDH，ServerHello 回 133B 未压缩点，共享密钥 66B。
        0x0019 => {
            let srv_secret = P521EphemeralSecret::generate();
            let srv_point = P521Sec1Point::from(srv_secret.public_key());
            let srv_pub = srv_point.as_ref().to_vec();
            let cli_pub = P521PublicKey::from_sec1_bytes(selected.client_share).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reality: bad p-521 client share",
                )
            })?;
            let shared = srv_secret.diffie_hellman(&cli_pub);
            let shared_bytes = shared.raw_secret_bytes().to_vec();
            (0x0019, srv_pub, shared_bytes)
        }
        // 纯 X25519（0x001d，默认兜底分支）。
        _ => {
            let client_pub: [u8; 32] = selected.client_share.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reality: bad x25519 share length",
                )
            })?;
            let shared = eph.diffie_hellman(&PublicKey::from(client_pub));
            (
                0x001d,
                eph_pub.as_bytes().to_vec(),
                shared.as_bytes().to_vec(),
            )
        }
    };

    eprintln!("rxray: negotiated TLS 1.3 suite {:#06x}", suite.id());
    let server_hello = build_server_hello(&hello, suite, share_group, &share_out);
    stream
        .write_all(&[
            22,
            3,
            3,
            (server_hello.len() >> 8) as u8,
            (server_hello.len() & 0xff) as u8,
        ])
        .await?;
    stream.write_all(&server_hello).await?;
    stream.flush().await?;

    let mut transcript = hello.raw.clone();
    transcript.extend_from_slice(&server_hello);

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
    if std::env::var_os("RXRAY_DBG").is_some() {
        let hx = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        eprintln!(
            "SDBG th={} c_hs={} s_hs={} suite={:?} shared={}",
            hx(&th),
            hx(&client_hs),
            hx(&server_hs),
            suite,
            hx(&shared)
        );
        eprintln!(
            "SDBG cr={} group={:#06x} mllen={:?}",
            hx(&hello.random),
            share_group,
            hello.mlkem_share.as_ref().map(|m| m.len())
        );
    }
    let server_finished_key = suite.expand_label(&server_hs, "finished", &[], hl);
    let client_finished_key = suite.expand_label(&client_hs, "finished", &[], hl);

    let mut wkeys = TrafficKeys::from_secret(suite, &server_hs);
    let mut rkeys = TrafficKeys::from_secret(suite, &client_hs);

    // `usage: "AUTHORITY_ISSUE"`：官方按 ClientHello 的 SNI 用 CA 现场签叶证书，
    // 同一 SNI 缓存复用（`getGetCertificateFunc`）。无 CA 时沿用配置里的证书。
    let issued = params
        .tls_cert
        .as_ref()
        .and_then(|c| c.issued_for(hello.sni.as_deref()));
    let tls_cert = issued.as_deref().or(params.tls_cert.as_deref());
    let (chain, reality_cert) = match tls_cert {
        Some(c) => (c.chain.clone(), None),
        None => (
            vec![params.cert.certificate(&auth.auth_key)],
            Some(params.cert.clone()),
        ),
    };
    let negotiated_alpn = negotiate_alpn(&params.alpn, hello.alpn.as_ref());
    let ee = build_encrypted_extensions(negotiated_alpn.as_deref());
    let cert_msg = build_certificate(&chain);
    transcript.extend_from_slice(&ee);
    transcript.extend_from_slice(&cert_msg);
    let cert_verify =
        build_certificate_verify(reality_cert.as_deref(), tls_cert, suite, &transcript);
    transcript.extend_from_slice(&cert_verify);
    let server_fin = finished(20, suite, &server_finished_key, &transcript);
    transcript.extend_from_slice(&server_fin);

    let mut flight = Vec::new();
    flight.extend_from_slice(&ee);
    flight.extend_from_slice(&cert_msg);
    flight.extend_from_slice(&cert_verify);
    flight.extend_from_slice(&server_fin);
    write_record(&mut stream, &mut wkeys, 22, &flight).await?;
    if std::env::var_os("RXRAY_DBG").is_some() {
        let hx = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        eprintln!("SDBG flighthex={}", hx(&flight));
    }

    // ---- 客户端 Finished -------------------------------------------------------
    let need = suite.transcript_hash(&transcript);
    let mut done = false;
    while !done {
        let (ct, plain) = read_record(&mut stream, &mut rkeys).await?;
        if std::env::var_os("RXRAY_DBG").is_some() {
            eprintln!("SDBG recv ct={} len={}", ct, plain.len());
        }
        if ct == 21 && std::env::var_os("RXRAY_DBG").is_some() {
            eprintln!(
                "SDBG alert level={} desc={}",
                plain.first().copied().unwrap_or(0),
                plain.get(1).copied().unwrap_or(0)
            );
        }
        if ct != 22 {
            continue;
        }
        let mut off = 0usize;
        while off + 4 <= plain.len() {
            let mt = plain[off];
            let ml = ((plain[off + 1] as usize) << 16)
                | ((plain[off + 2] as usize) << 8)
                | (plain[off + 3] as usize);
            let end = off + 4 + ml;
            if end > plain.len() {
                break;
            }
            if mt == 20 {
                let expect = finished_mac(suite, &client_finished_key, &need);
                if ml != hl || plain[off + 4..end] != expect[..] {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality: client finished mismatch",
                    ));
                }
                done = true;
            }
            off = end;
        }
    }

    let derived2 = suite.expand_label(&hs_secret, "derived", &empty_th, hl);
    let master = suite.hkdf_extract(&derived2, &zeros);
    let th_app = suite.transcript_hash(&transcript);
    let client_app = suite.expand_label(&master, "c ap traffic", &th_app, hl);
    let server_app = suite.expand_label(&master, "s ap traffic", &th_app, hl);

    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG handshake ok");
    }
    Ok(Accepted::Proxy(
        Tls13Stream::from_stream(
            stream,
            TrafficKeys::from_secret(suite, &client_app),
            TrafficKeys::from_secret(suite, &server_app),
        )
        .with_handshake_meta(hello.sni.clone(), negotiated_alpn.clone()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::RealityCert;

    fn client_hello_bytes() -> Vec<u8> {
        // 最小但结构合法的 hello：random + 32 字节 session id + 一个 cipher + x25519 份额
        let mut msg = Vec::new();
        msg.push(1u8);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&[3, 3]);
        msg.extend_from_slice(&[0x42u8; 32]);
        msg.push(32);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&2u16.to_be_bytes());
        msg.extend_from_slice(&0x1301u16.to_be_bytes());
        msg.push(1);
        msg.push(0);
        let mut ext = Vec::new();
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 2 + 32u16).to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 32u16).to_be_bytes());
        ext.extend_from_slice(&0x001du16.to_be_bytes());
        ext.extend_from_slice(&32u16.to_be_bytes());
        ext.extend_from_slice(&[7u8; 32]);
        msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        msg.extend_from_slice(&ext);
        let n = msg.len() - 4;
        msg[1] = (n >> 16) as u8;
        msg[2] = (n >> 8) as u8;
        msg[3] = n as u8;
        msg
    }

    #[test]
    fn parses_client_hello_offsets() {
        let raw = client_hello_bytes();
        let h = parse_client_hello(&raw).unwrap();
        assert_eq!(h.random, [0x42u8; 32]);
        assert_eq!(h.session_id, [0u8; 32]);
        assert_eq!(h.cipher_suites, vec![0x1301]);
        assert_eq!(h.x25519_share.unwrap(), [7u8; 32]);
    }

    fn p256_client_hello_bytes() -> Vec<u8> {
        // 与 client_hello_bytes 同构，仅 key_share 换成 0x0017 / 65 字节未压缩点。
        let mut msg = Vec::new();
        msg.push(1u8);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&[3, 3]);
        msg.extend_from_slice(&[0x42u8; 32]);
        msg.push(32);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&2u16.to_be_bytes());
        msg.extend_from_slice(&0x1301u16.to_be_bytes());
        msg.push(1);
        msg.push(0);
        let mut ext = Vec::new();
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 2 + 65u16).to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 65u16).to_be_bytes());
        ext.extend_from_slice(&0x0017u16.to_be_bytes());
        ext.extend_from_slice(&65u16.to_be_bytes());
        ext.extend_from_slice(&[0x04u8; 65]);
        msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        msg.extend_from_slice(&ext);
        let n = msg.len() - 4;
        msg[1] = (n >> 16) as u8;
        msg[2] = (n >> 8) as u8;
        msg[3] = n as u8;
        msg
    }

    #[test]
    fn parses_p256_client_hello_share() {
        let h = parse_client_hello(&p256_client_hello_bytes()).unwrap();
        assert_eq!(h.p256_share.unwrap(), [0x04u8; 65]);
        assert!(h.x25519_share.is_none());
    }

    fn p384_client_hello_bytes() -> Vec<u8> {
        // 与 p256_client_hello_bytes 同构，仅 key_share 换成 0x0018 / 97 字节未压缩点。
        let mut msg = Vec::new();
        msg.push(1u8);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&[3, 3]);
        msg.extend_from_slice(&[0x42u8; 32]);
        msg.push(32);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&2u16.to_be_bytes());
        msg.extend_from_slice(&0x1301u16.to_be_bytes());
        msg.push(1);
        msg.push(0);
        let mut ext = Vec::new();
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 2 + 97u16).to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 97u16).to_be_bytes());
        ext.extend_from_slice(&0x0018u16.to_be_bytes());
        ext.extend_from_slice(&97u16.to_be_bytes());
        ext.extend_from_slice(&[0x04u8; 97]);
        msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        msg.extend_from_slice(&ext);
        let n = msg.len() - 4;
        msg[1] = (n >> 16) as u8;
        msg[2] = (n >> 8) as u8;
        msg[3] = n as u8;
        msg
    }

    #[test]
    fn parses_p384_client_hello_share() {
        let h = parse_client_hello(&p384_client_hello_bytes()).unwrap();
        assert_eq!(h.p384_share.unwrap(), [0x04u8; 97]);
        assert!(h.p256_share.is_none());
        assert!(h.x25519_share.is_none());
    }

    fn secp256r1_mlkem_client_hello_bytes() -> Vec<u8> {
        // 与 p384 helper 同构，key_share 换成 0x11eb / 1249 字节（ML-KEM ek 1184 + P-256 点 65）。
        let mut msg = Vec::new();
        msg.push(1u8);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&[3, 3]);
        msg.extend_from_slice(&[0x42u8; 32]);
        msg.push(32);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&2u16.to_be_bytes());
        msg.extend_from_slice(&0x1301u16.to_be_bytes());
        msg.push(1);
        msg.push(0);
        let share: Vec<u8> = std::iter::repeat_n(0x01u8, 1184)
            .chain(std::iter::repeat_n(0x04u8, 65))
            .collect();
        let mut ext = Vec::new();
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 2 + share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&0x11ebu16.to_be_bytes());
        ext.extend_from_slice(&(share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&share);
        msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        msg.extend_from_slice(&ext);
        let n = msg.len() - 4;
        msg[1] = (n >> 16) as u8;
        msg[2] = (n >> 8) as u8;
        msg[3] = n as u8;
        msg
    }

    #[test]
    fn parses_secp256r1_mlkem_client_hello_share() {
        let h = parse_client_hello(&secp256r1_mlkem_client_hello_bytes()).unwrap();
        let s = h.p256_mlkem_share.expect("0x11eb share");
        assert_eq!(s.len(), 1249);
        assert!(h.mlkem_share.is_none());
        assert!(h.p256_share.is_none());
    }

    fn secp384r1_mlkem_client_hello_bytes() -> Vec<u8> {
        // 与 secp256r1 helper 同构，key_share 换成 0x11ed / 1665 字节（ML-KEM1024 ek 1568 + P-384 点 97）。
        let mut msg = Vec::new();
        msg.push(1u8);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&[3, 3]);
        msg.extend_from_slice(&[0x42u8; 32]);
        msg.push(32);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&2u16.to_be_bytes());
        msg.extend_from_slice(&0x1301u16.to_be_bytes());
        msg.push(1);
        msg.push(0);
        let share: Vec<u8> = std::iter::repeat_n(0x01u8, 1568)
            .chain(std::iter::repeat_n(0x04u8, 97))
            .collect();
        let mut ext = Vec::new();
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 2 + share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&0x11edu16.to_be_bytes());
        ext.extend_from_slice(&(share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&share);
        msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        msg.extend_from_slice(&ext);
        let n = msg.len() - 4;
        msg[1] = (n >> 16) as u8;
        msg[2] = (n >> 8) as u8;
        msg[3] = n as u8;
        msg
    }

    #[test]
    fn parses_secp384r1_mlkem_client_hello_share() {
        let h = parse_client_hello(&secp384r1_mlkem_client_hello_bytes()).unwrap();
        let s = h.p384_mlkem_share.expect("0x11ed share");
        assert_eq!(s.len(), 1665);
        assert!(h.mlkem_share.is_none());
        assert!(h.p384_share.is_none());
    }

    fn hello_with_shares(
        x25519: Option<[u8; 32]>,
        p256: Option<[u8; 65]>,
        mlkem: Option<Vec<u8>>,
    ) -> ClientHello {
        ClientHello {
            raw: Vec::new(),
            random: [0u8; 32],
            session_id: [0u8; 32],
            sni: None,
            alpn: None,
            cipher_suites: Vec::new(),
            x25519_share: x25519,
            p256_share: p256,
            p384_share: None,
            p521_share: None,
            mlkem_share: mlkem,
            p256_mlkem_share: None,
            p384_mlkem_share: None,
        }
    }

    #[test]
    fn select_server_group_default_keeps_mlkem_then_x25519() {
        // 默认（空偏好）：ML-KEM 混合优先。
        let h = hello_with_shares(Some([1u8; 32]), Some([2u8; 65]), Some(vec![3u8; 40]));
        assert_eq!(select_server_group(&[], &h).map(|s| s.group), Some(0x11ec));
        // 无混合、有 X25519 → X25519。
        let h = hello_with_shares(Some([1u8; 32]), Some([2u8; 65]), None);
        assert_eq!(select_server_group(&[], &h).map(|s| s.group), Some(0x001d));
        // 默认不主动选 P-256（保持历史 X25519/MLKEM 行为，零回归）。
        let h = hello_with_shares(None, Some([2u8; 65]), None);
        assert!(select_server_group(&[], &h).is_none());
        // 三类份额都没有 → None。
        let h = hello_with_shares(None, None, None);
        assert!(select_server_group(&[], &h).is_none());
    }

    #[test]
    fn select_server_group_honors_server_preference_order() {
        let x = Some([1u8; 32]);
        let p = Some([2u8; 65]);
        let m = Some(vec![3u8; 40]);
        // 服务端偏好 P-256，客户端三者都给 → 选 P-256（服务端顺序压过客户端）。
        let h = hello_with_shares(x, p, m.clone());
        assert_eq!(
            select_server_group(&[0x0017, 0x001d, 0x11ec], &h).map(|s| s.group),
            Some(0x0017)
        );
        // 偏好 X25519 在前 → 选 X25519。
        assert_eq!(
            select_server_group(&[0x001d, 0x0017], &h).map(|s| s.group),
            Some(0x001d)
        );
        // 偏好混合组 → 0x11ec。
        assert_eq!(
            select_server_group(&[0x11ec], &h).map(|s| s.group),
            Some(0x11ec)
        );
        // 服务端只要 P-256，客户端只给 X25519 → 无交集（握手失败）。
        let hx = hello_with_shares(x, None, None);
        assert!(select_server_group(&[0x0017], &hx).is_none());
        // 服务端偏好里有客户端不支持的组，跳过并落到支持的组。
        let hp = hello_with_shares(None, p, None);
        assert_eq!(
            select_server_group(&[0x001d, 0x0017], &hp).map(|s| s.group),
            Some(0x0017)
        );
    }

    #[test]
    fn select_server_group_p384_preference() {
        let mut h = hello_with_shares(None, None, None);
        h.p384_share = Some([0x04u8; 97]);
        // 服务端偏好 P-384，客户端只给 P-384 → 选 0x0018。
        assert_eq!(
            select_server_group(&[0x0018], &h).map(|s| s.group),
            Some(0x0018)
        );
        // 偏好 [P-256, P-384]，客户端只有 P-384 → 跳过 P-256 选 P-384。
        assert_eq!(
            select_server_group(&[0x0017, 0x0018], &h).map(|s| s.group),
            Some(0x0018)
        );
        // 服务端只要 P-256，客户端只有 P-384 → 无交集（握手失败）。
        assert!(select_server_group(&[0x0017], &h).is_none());
    }

    #[test]
    fn select_server_group_secp256r1_mlkem_preference() {
        let mut h = hello_with_shares(None, None, None);
        h.p256_mlkem_share = Some(vec![0u8; 1249]);
        // 服务端偏好 0x11eb，客户端只给该份额 → 选中。
        assert_eq!(
            select_server_group(&[0x11eb], &h).map(|s| s.group),
            Some(0x11eb)
        );
        // 偏好 [0x11ec, 0x11eb]，客户端只有 0x11eb → 跳过 0x11ec 选 0x11eb。
        assert_eq!(
            select_server_group(&[0x11ec, 0x11eb], &h).map(|s| s.group),
            Some(0x11eb)
        );
        // 服务端只要 0x11ec，客户端只有 0x11eb → 无交集。
        assert!(select_server_group(&[0x11ec], &h).is_none());
    }

    #[test]
    fn select_server_group_secp384r1_mlkem_preference() {
        let mut h = hello_with_shares(None, None, None);
        h.p384_mlkem_share = Some(vec![0u8; 1665]);
        // 服务端偏好 0x11ed，客户端只给该份额 → 选中。
        assert_eq!(
            select_server_group(&[0x11ed], &h).map(|s| s.group),
            Some(0x11ed)
        );
        // 偏好 [0x11ec, 0x11ed]，客户端只有 0x11ed → 跳过 0x11ec 选 0x11ed。
        assert_eq!(
            select_server_group(&[0x11ec, 0x11ed], &h).map(|s| s.group),
            Some(0x11ed)
        );
        // 服务端只要 0x11ec，客户端只有 0x11ed → 无交集。
        assert!(select_server_group(&[0x11ec], &h).is_none());
    }

    fn p521_client_hello_bytes() -> Vec<u8> {
        // P-521 纯曲线：key_share 0x0019 / 133 字节（0x04 + 132 占位；parse 不校验点合法性）。
        let mut msg = Vec::new();
        msg.push(1u8);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&[3, 3]);
        msg.extend_from_slice(&[0x42u8; 32]);
        msg.push(32);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&2u16.to_be_bytes());
        msg.extend_from_slice(&0x1301u16.to_be_bytes());
        msg.push(1);
        msg.push(0);
        let share: Vec<u8> = std::iter::repeat_n(0x04u8, 133).collect();
        let mut ext = Vec::new();
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + 2 + share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&(2 + 2 + share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&0x0019u16.to_be_bytes());
        ext.extend_from_slice(&(share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&share);
        msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        msg.extend_from_slice(&ext);
        let n = msg.len() - 4;
        msg[1] = (n >> 16) as u8;
        msg[2] = (n >> 8) as u8;
        msg[3] = n as u8;
        msg
    }

    #[test]
    fn parses_p521_client_hello_share() {
        let h = parse_client_hello(&p521_client_hello_bytes()).unwrap();
        let s = h.p521_share.expect("0x0019 share");
        assert_eq!(s.len(), 133);
        assert!(h.p256_share.is_none());
        assert!(h.p384_share.is_none());
    }

    #[test]
    fn select_server_group_p521_preference() {
        let mut h = hello_with_shares(None, None, None);
        h.p521_share = Some([0x04u8; 133]);
        // 服务端偏好 P-521，客户端只给 P-521 → 选 0x0019。
        assert_eq!(
            select_server_group(&[0x0019], &h).map(|s| s.group),
            Some(0x0019)
        );
        // 偏好 [P-384, P-521]，客户端只有 P-521 → 跳过 P-384 选 P-521。
        assert_eq!(
            select_server_group(&[0x0018, 0x0019], &h).map(|s| s.group),
            Some(0x0019)
        );
        // 服务端只要 P-384，客户端只有 P-521 → 无交集。
        assert!(select_server_group(&[0x0018], &h).is_none());
    }

    #[tokio::test]
    async fn reassembles_client_hello_split_across_records() {
        // 模拟 `finalmask.tcp.fragment`：把一条 ClientHello 拆成 3 条 TLS record。
        let hello = client_hello_bytes();
        let pieces = [&hello[..4], &hello[4..40], &hello[40..]];
        let (mut first_hdr, mut first_body) = ([0u8; 5], Vec::new());
        first_body.extend_from_slice(pieces[0]);
        first_hdr[0] = 22;
        first_hdr[1] = 3;
        first_hdr[2] = 1;
        first_hdr[3] = (pieces[0].len() >> 8) as u8;
        first_hdr[4] = pieces[0].len() as u8;

        let mut replayed = Vec::new();
        replayed.extend_from_slice(&first_hdr);
        replayed.extend_from_slice(&first_body);

        let (mut client, mut peer) = tokio::io::duplex(4096);
        for piece in &pieces[1..] {
            let hdr = [22u8, 3, 1, (piece.len() >> 8) as u8, piece.len() as u8];
            tokio::io::AsyncWriteExt::write_all(&mut peer, &hdr)
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut peer, piece)
                .await
                .unwrap();
        }

        let out = assemble_hello_across_records(&mut client, first_body, &mut replayed)
            .await
            .expect("should reassemble");
        assert_eq!(out, hello);
        // fallback 需要原样重放的完整字节也在。
        assert_eq!(replayed.len(), hello.len() + 3 * 5);
    }

    #[tokio::test]
    async fn rejects_following_record_that_is_not_handshake() {
        let hello = client_hello_bytes();
        let (mut client, mut peer) = tokio::io::duplex(4096);
        // 首片只给了 4 字节握手头，后续来了 application data record → 无法重组。
        tokio::io::AsyncWriteExt::write_all(&mut peer, &[23u8, 3, 3, 0, 4, 1, 2, 3, 4])
            .await
            .unwrap();
        let mut replayed = Vec::new();
        let out =
            assemble_hello_across_records(&mut client, hello[..4].to_vec(), &mut replayed).await;
        assert!(out.is_none());
    }

    #[test]
    fn rejects_hello_with_short_session_id() {
        let mut raw = client_hello_bytes();
        raw[38] = 8;
        assert!(parse_client_hello(&raw).is_err());
    }

    #[test]
    fn alpn_negotiation_uses_server_preference() {
        // 服务端列表顺序压过客户端顺序，与 Go 的 negotiateALPN 一致。
        let server = vec!["h2".to_string(), "http/1.1".to_string()];
        let client = Some(vec![b"http/1.1".to_vec(), b"h2".to_vec()]);
        assert_eq!(
            negotiate_alpn(&server, client.as_ref()).as_deref(),
            Some("h2")
        );

        // 只有交集成员被接受。
        let client = Some(vec![b"http/1.1".to_vec()]);
        assert_eq!(
            negotiate_alpn(&server, client.as_ref()).as_deref(),
            Some("http/1.1")
        );

        // 没有服务端列表：回显客户端的第一个协议（历史行为）。
        let client = Some(vec![b"h2".to_vec()]);
        assert_eq!(negotiate_alpn(&[], client.as_ref()).as_deref(), Some("h2"));

        // 没有共同协议：宁可不协商，也不要终止握手。
        let client = Some(vec![b"acme-tls/1".to_vec()]);
        assert_eq!(negotiate_alpn(&server, client.as_ref()), None);

        // 客户端完全没有提供 ALPN。
        assert_eq!(negotiate_alpn(&server, None), None);
    }

    #[test]
    fn sealed_session_id_roundtrips_with_server_key() {
        // 客户端侧封装（算法同 src/tls13.rs），服务端侧解封
        let server_priv = StaticSecret::random_from_rng(OsRng);
        let server_pub = PublicKey::from(&server_priv);
        let client_eph = StaticSecret::random_from_rng(OsRng);

        let shared = client_eph.diffie_hellman(&server_pub);
        let mut hello = client_hello_bytes();
        let pubkey = PublicKey::from(&client_eph).to_bytes();
        let n = hello.len();
        hello[n - 32..].copy_from_slice(&pubkey); // key_share of the test hello
        let mut random = [0u8; 32];
        random.copy_from_slice(&hello[6..38]);
        hello[39..71].fill(0);
        let hk = Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes());
        let mut auth = [0u8; 32];
        hk.expand(b"REALITY", &mut auth).unwrap();

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut plain = [0u8; 16];
        plain[0] = 1;
        plain[4..8].copy_from_slice(&ts.to_be_bytes());
        plain[8..12].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);

        let zeroed = hello.clone();
        let cipher = Aes256Gcm::new_from_slice(&auth).unwrap();
        let sealed = cipher
            .encrypt(
                aes_gcm::Nonce::from_slice(&random[20..32]),
                Payload {
                    msg: &plain,
                    aad: &zeroed,
                },
            )
            .unwrap();
        hello[39..71].copy_from_slice(&sealed[..32]);

        let h = parse_client_hello(&hello).unwrap();
        let params = RealityServerParams {
            http_obfs: false,
            private_key: server_priv,
            short_ids: vec![vec![0xaa, 0xbb, 0xcc, 0xdd]],
            server_names: vec![],
            dest: "127.0.0.1:1".into(),
            max_time_diff_secs: 60,
            cert: Arc::new(RealityCert::generate().unwrap()),
            tls_cert: None,
            ws: None,
            plain: false,
            httpupgrade: None,
            xhttp: false,
            xhttp_h2: false,
            grpc: None,
            alpn: vec![],
            curve_groups: Vec::new(),
            trusted_xff: Vec::new(),
            tcp_masks: Vec::new(),
        };
        let pubk = h.x25519_share.expect("share");
        let ok = try_reality_auth(&h, &params, pubk).expect("must authenticate");
        assert_ne!(ok.auth_key, [0u8; 32]);

        // shortId 不同的服务端必须拒掉同一个 hello
        let strict = RealityServerParams {
            http_obfs: false,
            private_key: StaticSecret::random_from_rng(OsRng),
            short_ids: params.short_ids.clone(),
            server_names: vec![],
            dest: params.dest.clone(),
            max_time_diff_secs: 60,
            cert: params.cert.clone(),
            tls_cert: None,
            ws: None,
            plain: false,
            httpupgrade: None,
            xhttp: false,
            xhttp_h2: false,
            grpc: None,
            alpn: vec![],
            curve_groups: Vec::new(),
            trusted_xff: Vec::new(),
            tcp_masks: Vec::new(),
        };
        assert!(
            try_reality_auth(&h, &strict, h.x25519_share.expect("share")).is_none(),
            "wrong static key must fail"
        );

        // 静态密钥相同但 shortId 未知
        let wrong_sid = RealityServerParams {
            http_obfs: false,
            private_key: StaticSecret::random_from_rng(OsRng),
            short_ids: vec![vec![0x11, 0x22, 0x33, 0x44]],
            server_names: vec![],
            dest: params.dest.clone(),
            max_time_diff_secs: 60,
            cert: params.cert.clone(),
            tls_cert: None,
            ws: None,
            plain: false,
            httpupgrade: None,
            xhttp: false,
            xhttp_h2: false,
            grpc: None,
            alpn: vec![],
            curve_groups: Vec::new(),
            trusted_xff: Vec::new(),
            tcp_masks: Vec::new(),
        };
        assert!(try_reality_auth(&h, &wrong_sid, h.x25519_share.expect("share")).is_none());
    }
}
