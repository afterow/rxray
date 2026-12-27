//! 提供从 `tlsSettings.certificates[]` 加载的证书（PEM 链 + 私钥）。
//!
//! 真正的 REALITY 客户端从不做 CA 校验，因此用按连接生成的
//! ed25519/HMAC 证书。普通 `security: "tls"` 的对端会校验，
//! 所以配置里的证书必须原样下发，CertificateVerify 必须
//! 用它自己的私钥签名（ECDSA P-256 / RSA-PSS / Ed25519）。

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, RsaKeyPair};
use ring::{rand as ring_rand, signature};

pub struct ServerCert {
    /// 叶子证书在前，中间证书在后（TLS 按此顺序发送证书链）。
    pub chain: Vec<Vec<u8>>,
    key: Key,
    /// 现场签发叶证书的 PKCS#8 私钥；QUIC 侧要把它转成 rustls 的签名键。
    key_pkcs8: Option<Vec<u8>>,
    /// 官方 `usage: "AUTHORITY_ISSUE"`：用 CA 按 SNI 现场签叶证书。
    issuer: Option<Issuer>,
}

/// CA 签发上下文（官方 `tls.Config.getGetCertificateFunc` 的 `ca []*Certificate`）。
struct Issuer {
    ca_der: Vec<u8>,
    ca: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
    build_chain: bool,
    cache: Mutex<HashMap<String, Arc<ServerCert>>>,
}

enum Key {
    Ed25519(Ed25519KeyPair),
    Ecdsa(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

impl Key {
    fn from_pkcs8(d: &[u8]) -> io::Result<Key> {
        if let Ok(kp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(d) {
            Ok(Key::Ed25519(kp))
        } else if let Ok(kp) = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            d,
            &ring_rand::SystemRandom::new(),
        ) {
            Ok(Key::Ecdsa(kp))
        } else if let Ok(kp) = RsaKeyPair::from_pkcs8(d) {
            Ok(Key::Rsa(kp))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported private key type",
            ))
        }
    }
}

/// 把「证书/私钥配对失败」的本地报错映射成 Go `crypto/tls.X509KeyPair` 的文案，
/// 供 `[Warning] transport/internet/tls: ignoring invalid X509 key pair > …` 逐字对齐。
fn go_x509_key_pair_error(cert_pem: &[u8], key_pem: &[u8], local: &str) -> String {
    let cert_has_pem = cert_pem.windows(11).any(|w| w == b"-----BEGIN ");
    let key_has_pem = key_pem.windows(11).any(|w| w == b"-----BEGIN ");
    let key_has_cert_block = key_pem
        .windows(27)
        .any(|w| w == b"-----BEGIN CERTIFICATE-----");
    if local.contains("has no CERTIFICATE block") || !cert_has_pem {
        return "tls: failed to find any PEM data in certificate input".to_string();
    }
    if local.contains("has no PRIVATE KEY block") {
        if key_has_cert_block {
            return "tls: found a certificate rather than a key in the PEM for the private key"
                .to_string();
        }
        if !key_has_pem {
            return "tls: failed to find any PEM data in key input".to_string();
        }
        return "tls: failed to find any PEM data in key input".to_string();
    }
    format!("tls: {local}")
}

impl ServerCert {
    pub fn load(cert_path: &str, key_path: &str) -> io::Result<Arc<ServerCert>> {
        Self::load_with_usage(cert_path, key_path, None, false)
    }

    /// `usage` 取官方枚举名（也接受反向转换后的 `issue` / `verify`）。
    pub fn load_with_usage(
        cert_path: &str,
        key_path: &str,
        usage: Option<&str>,
        build_chain: bool,
    ) -> io::Result<Arc<ServerCert>> {
        let cert_pem = std::fs::read(cert_path)
            .map_err(|e| io::Error::new(e.kind(), format!("read {cert_path}: {e}")))?;
        let key_pem = std::fs::read(key_path)
            .map_err(|e| io::Error::new(e.kind(), format!("read {key_path}: {e}")))?;
        let mut rd = std::io::BufReader::new(&cert_pem[..]);
        let chain: Vec<Vec<u8>> = rustls_pemfile::certs(&mut rd)
            .filter_map(|c| c.ok())
            .map(|c| c.to_vec())
            .collect();
        if chain.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "certificate file has no CERTIFICATE block",
            ));
        }
        let mut rd = std::io::BufReader::new(&key_pem[..]);
        let key_der = rustls_pemfile::private_key(&mut rd)
            .map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("read private key: {e}"))
            })?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "key file has no PRIVATE KEY block",
                )
            })?;
        let key = match key_der.secret_der() {
            d if d.first() == Some(&0x30) => {
                // 先试 Ed25519（PKCS#8 v1，OID 1.3.101.112），再试 ECDSA P-256，最后 RSA。
                if let Ok(kp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(d) {
                    Key::Ed25519(kp)
                } else if let Ok(kp) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    d,
                    &ring_rand::SystemRandom::new(),
                ) {
                    Key::Ecdsa(kp)
                } else if let Ok(kp) = RsaKeyPair::from_pkcs8(d) {
                    Key::Rsa(kp)
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported private key type",
                    ));
                }
            }
            _ => {
                // 原始 ed25519 种子
                Key::Ed25519(
                    Ed25519KeyPair::from_seed_unchecked(key_der.secret_der()).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("ed25519 seed: {e}"))
                    })?,
                )
            }
        };
        let issue = usage
            .map(|u| u.eq_ignore_ascii_case("issue") || u.eq_ignore_ascii_case("AUTHORITY_ISSUE"))
            .unwrap_or(false);
        let issuer = if issue {
            let cert_pem = String::from_utf8_lossy(&cert_pem).to_string();
            let key_pem = String::from_utf8_lossy(&key_pem).to_string();
            let ca = rcgen::CertificateParams::from_ca_cert_pem(&cert_pem).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("authority issue: parse CA certificate: {e}"),
                )
            })?;
            let ca_key = rcgen::KeyPair::from_pem(&key_pem).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("authority issue: parse CA key: {e}"),
                )
            })?;
            // `from_ca_cert_pem` 只还原参数，不自签；用它恢复出带扩展的 CA 对象。
            let ca = ca.self_signed(&ca_key).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("authority issue: rebuild CA: {e}"),
                )
            })?;
            Some(Issuer {
                ca_der: chain[0].clone(),
                ca,
                ca_key,
                build_chain,
                cache: Mutex::new(HashMap::new()),
            })
        } else {
            None
        };
        Ok(Arc::new(ServerCert {
            chain,
            key,
            key_pkcs8: None,
            issuer,
        }))
    }

    /// 有 CA 时按 SNI 签发/取缓存的叶证书；无 CA 或 SNI 为空返回 `None`，
    /// 调用方沿用配置里的证书。
    pub fn issued_for(&self, sni: Option<&str>) -> Option<Arc<ServerCert>> {
        let issuer = self.issuer.as_ref()?;
        let name = sni.filter(|s| !s.is_empty())?;
        if let Some(c) = issuer.cache.lock().ok()?.get(name).cloned() {
            return Some(c);
        }
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).ok()?;
        // 官方 `cert.Generate(parent, CommonName(domain), DNSNames(domain))`：CN 也用 SNI。
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name.to_string());
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).ok()?;
        let leaf = params.signed_by(&kp, &issuer.ca, &issuer.ca_key).ok()?;
        let key = Key::from_pkcs8(kp.serialize_der().as_slice()).ok()?;
        let mut chain = vec![leaf.der().to_vec()];
        if issuer.build_chain {
            chain.push(issuer.ca_der.clone());
        }
        let cert = Arc::new(ServerCert {
            chain,
            key,
            key_pkcs8: Some(kp.serialize_der()),
            issuer: None,
        });
        if let Ok(mut g) = issuer.cache.lock() {
            g.insert(name.to_string(), cert.clone());
        }
        Some(cert)
    }

    /// 对 `message` 做 CertificateVerify 用的 `(scheme_id, signature)`。
    pub fn sign(&self, message: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        let rng = ring_rand::SystemRandom::new();
        match &self.key {
            Key::Ed25519(kp) => Ok((0x0807, kp.sign(message).as_ref().to_vec())),
            Key::Ecdsa(kp) => {
                let sig = kp
                    .sign(&rng, message)
                    .map_err(|_| io::Error::other("ecdsa sign failed"))?;
                Ok((0x0403, sig.as_ref().to_vec()))
            }
            Key::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&signature::RSA_PSS_SHA256, &rng, message, &mut sig)
                    .map_err(|_| io::Error::other("rsa sign failed"))?;
                Ok((0x0804, sig))
            }
        }
    }
}
/// rustls 的 `ResolvesServerCert`：有 SNI 就取/签叶证书，没 SNI 回退配置里的证书。
struct SniResolver {
    base: Arc<ServerCert>,
    fallback: Arc<CertifiedKey>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SniResolver")
            .field("chain_len", &self.base.chain.len())
            .finish()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Some(sni) = hello.server_name().filter(|s| !s.is_empty()) else {
            return Some(self.fallback.clone());
        };
        if let Ok(g) = self.cache.lock() {
            if let Some(k) = g.get(sni) {
                return Some(k.clone());
            }
        }
        let issued = self.base.issued_for(Some(sni))?;
        let key = issued.certified_key()?;
        if let Ok(mut g) = self.cache.lock() {
            g.insert(sni.to_string(), key.clone());
        }
        Some(key)
    }
}

impl ServerCert {
    fn certified_key(&self) -> Option<Arc<CertifiedKey>> {
        let der = self.key_pkcs8.as_ref()?;
        let key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            der.clone().into(),
        ))
        .ok()?;
        Some(Arc::new(CertifiedKey::new(
            self.chain
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect(),
            key,
        )))
    }
}

/// 已解析 TLS 组 ID（与 `peer_verify::resolve_curve_names` 词表一致）。
const KX_X25519: u16 = 0x001d;
const KX_P256: u16 = 0x0017;
const KX_P384: u16 = 0x0018;
const KX_P521: u16 = 0x0019;
const KX_X25519_MLKEM768: u16 = 0x11ec;
const KX_P256_MLKEM768: u16 = 0x11eb;
const KX_P384_MLKEM1024: u16 = 0x11ed;

/// ring provider 支持的组 ID（ring 0.17 仅经典三组）。
#[cfg(not(feature = "rustls-aws-lc-rs"))]
fn ring_kx_group_for_id(id: u16) -> Option<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::ring::kx_group;
    match id {
        KX_X25519 => Some(kx_group::X25519),
        KX_P256 => Some(kx_group::SECP256R1),
        KX_P384 => Some(kx_group::SECP384R1),
        _ => None,
    }
}

/// aws-lc-rs provider 支持的组 ID（feature `rustls-aws-lc-rs`）。
///
/// 覆盖经典三组与 ML-KEM 混合组 0x11ec/0x11eb；**仍不含** P-521(0x0019) 与
/// SecP384r1MLKEM1024(0x11ed)。
#[cfg(feature = "rustls-aws-lc-rs")]
fn aws_kx_group_for_id(id: u16) -> Option<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    match id {
        KX_X25519 => Some(kx_group::X25519),
        KX_P256 => Some(kx_group::SECP256R1),
        KX_P384 => Some(kx_group::SECP384R1),
        KX_X25519_MLKEM768 => Some(kx_group::X25519MLKEM768),
        KX_P256_MLKEM768 => Some(kx_group::SECP256R1MLKEM768),
        _ => None,
    }
}

/// 按服务端偏好顺序，用给定 provider 能力把组 ID 组装成自定义 `CryptoProvider`。
///
/// - 偏好为空：原样返回 `base`（provider 默认组，零回归）。
/// - 非空：保序、去重映射；映射不到的 ID 记入 `unsupported` 并告警。
/// - 过滤后一个可用组都没有：告警并回退 `base`，避免 QUIC 入站因配置组不可用而拒绝握手。
fn assemble_kx_provider(
    curve_groups: &[u16],
    base: rustls::crypto::CryptoProvider,
    map: impl Fn(u16) -> Option<&'static dyn rustls::crypto::SupportedKxGroup>,
    provider_name: &str,
) -> Arc<rustls::crypto::CryptoProvider> {
    if curve_groups.is_empty() {
        return Arc::new(base);
    }
    let mut kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    let mut unsupported: Vec<u16> = Vec::new();
    for id in curve_groups {
        match map(*id) {
            Some(group) => {
                // 同一 trait object 指针去重，避免偏好里重复写同一曲线。
                if !kx_groups.iter().any(|g| std::ptr::eq(*g, group)) {
                    kx_groups.push(group);
                }
            }
            None => unsupported.push(*id),
        }
    }
    if kx_groups.is_empty() {
        eprintln!(
            "[tls] rustls/QUIC 服务端 curvePreferences={curve_groups:?} 均不被 {provider_name} provider 支持，回退其默认组"
        );
        return Arc::new(base);
    }
    if !unsupported.is_empty() {
        eprintln!(
            "[tls] rustls/QUIC 服务端 {provider_name} provider 忽略不支持的曲线 {unsupported:?}，实际按偏好顺序选组"
        );
    }
    Arc::new(rustls::crypto::CryptoProvider { kx_groups, ..base })
}

/// 按编译 feature 选择默认 provider 与组映射：启用 `rustls-aws-lc-rs` 时用 aws-lc-rs
/// （覆盖 ML-KEM 混合组），否则用 ring（仅经典三组）。
///
/// 启用 `rustls-p521` 时，在 ring/aws 基础映射之上叠加自定义 P-521(0x0019) 组；
/// 该组仅在 `curve_groups` 显式包含 0x0019 时才会被选中，空偏好不会主动加入，
/// 因此默认构建（不启用 `rustls-p521`）与启用该 feature 但未配置 P-521 时均零回归。
fn build_kx_provider(curve_groups: &[u16]) -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "rustls-aws-lc-rs")]
    let (base, base_map, provider_name) = (
        rustls::crypto::aws_lc_rs::default_provider(),
        aws_kx_group_for_id,
        "aws-lc-rs",
    );
    #[cfg(not(feature = "rustls-aws-lc-rs"))]
    let (base, base_map, provider_name) = (
        rustls::crypto::ring::default_provider(),
        ring_kx_group_for_id,
        "ring",
    );

    // 先查 ring/aws 内置映射；都不识别且启用 rustls-p521 时，回退到自定义 P-521 组。
    let map = |id: u16| -> Option<&'static dyn rustls::crypto::SupportedKxGroup> {
        if let Some(group) = base_map(id) {
            return Some(group);
        }
        #[cfg(feature = "rustls-p521")]
        if id == KX_P521 {
            return Some(super::rustls_p521::P521_KX_GROUP);
        }
        None
    };

    assemble_kx_provider(curve_groups, base, map, provider_name)
}

/// 建 QUIC/h3 用的 rustls 服务端配置；`usage` 为 AUTHORITY_ISSUE 时按 SNI 现场签叶证书，
/// 否则等价于原来的 `with_single_cert`。
///
/// `curve_groups` 是已解析的 TLS 组 ID（来自 `TlsSettings.curve_preferences`）。
/// 非空时按服务端偏好顺序定制 provider 的 `kx_groups`（rustls 服务端按该顺序与客户端求交集）；
/// 当前编译的 provider 不支持的组被忽略并告警，过滤后为空则回退该 provider 默认组，保证
/// QUIC/h3/masque/hysteria 入站零回归。默认 ring 仅支持 X25519/P-256/P-384；启用
/// `rustls-aws-lc-rs` feature 后额外支持 0x11ec/0x11eb 混合组；启用 `rustls-p521`
/// feature 后通过自定义 `SupportedKxGroup` 支持纯 P-521(0x0019)。
/// SecP384r1MLKEM1024(0x11ed) 因 rustls `NamedGroup` 无对应变体（无法在 wire 编码），
/// 暂不支持。
/// 官方 `transport/internet/tls.Config.BuildCertificates` 的语义：证书/私钥按
/// `tls.X509KeyPair` 配对，**配对失败只打 Warning 并跳过这对证书**，进程照常启动
/// （实测 vless+tls 给 certificateFile==keyFile 时官方 rc 不变、照常 `started`，
/// 只有客户端握手会失败）。读文件的错误仍然是致命的（官方 `infra/conf` 阶段就报）。
pub fn load_pair_or_warn(
    cert_path: &str,
    key_path: &str,
    usage: Option<&str>,
    build_chain: bool,
) -> io::Result<Option<Arc<ServerCert>>> {
    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| io::Error::new(e.kind(), format!("read {cert_path}: {e}")))?;
    let key_pem = std::fs::read(key_path)
        .map_err(|e| io::Error::new(e.kind(), format!("read {key_path}: {e}")))?;
    match ServerCert::load_with_usage(cert_path, key_path, usage, build_chain) {
        Ok(c) => Ok(Some(c)),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            let inner = go_x509_key_pair_error(&cert_pem, &key_pem, &e.to_string());
            crate::log_line(
                crate::LogLevel::Warning,
                &format!("transport/internet/tls: ignoring invalid X509 key pair > {inner}"),
            );
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub fn rustls_server_config(
    cert_path: &str,
    key_path: &str,
    usage: Option<&str>,
    build_chain: bool,
    alpn: &[&str],
    curve_groups: &[u16],
) -> io::Result<rustls::ServerConfig> {
    let base = ServerCert::load_with_usage(cert_path, key_path, usage, build_chain)?;
    let provider = build_kx_provider(curve_groups);
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("tls: provider: {e}")))?
        .with_no_client_auth();
    let key_der = std::fs::read(key_path)
        .map_err(|e| io::Error::new(e.kind(), format!("read {key_path}: {e}")))?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(&key_der[..]))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("read private key: {e}")))?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "key file has no PRIVATE KEY block",
            )
        })?;
    let mut cfg = if base.issuer.is_some() {
        let signing = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("cert/key: {e}")))?;
        let fallback = Arc::new(CertifiedKey::new(
            base.chain
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect(),
            signing,
        ));
        builder.with_cert_resolver(Arc::new(SniResolver {
            base,
            fallback,
            cache: Mutex::new(HashMap::new()),
        }))
    } else {
        let certs = base
            .chain
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect::<Vec<_>>();
        builder
            .with_single_cert(certs, key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("cert/key: {e}")))?
    };
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    Ok(cfg)
}

#[cfg(test)]
mod pair_error_tests {
    use super::go_x509_key_pair_error;

    const CERT: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

    /// 官方 `tls.X509KeyPair` 的三种失败文案要逐字对上：
    /// 证书缺 PEM / 私钥位置给的是证书 / 私钥缺 PEM。
    #[test]
    fn go_x509_key_pair_messages() {
        assert_eq!(
            go_x509_key_pair_error(b"", CERT, "certificate file has no CERTIFICATE block"),
            "tls: failed to find any PEM data in certificate input"
        );
        assert_eq!(
            go_x509_key_pair_error(CERT, CERT, "key file has no PRIVATE KEY block"),
            "tls: found a certificate rather than a key in the PEM for the private key"
        );
        assert_eq!(
            go_x509_key_pair_error(CERT, b"", "key file has no PRIVATE KEY block"),
            "tls: failed to find any PEM data in key input"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::assemble_kx_provider;
    use super::*;

    fn ring_names(provider: &rustls::crypto::CryptoProvider) -> Vec<u16> {
        provider
            .kx_groups
            .iter()
            .map(|g| u16::from(g.name()))
            .collect()
    }

    /// 测试内自带 ring 映射，避免依赖被 feature 门控的生产函数（ring 始终是依赖）。
    fn ring_map(id: u16) -> Option<&'static dyn rustls::crypto::SupportedKxGroup> {
        use rustls::crypto::ring::kx_group;
        match id {
            0x001d => Some(kx_group::X25519),
            0x0017 => Some(kx_group::SECP256R1),
            0x0018 => Some(kx_group::SECP384R1),
            _ => None,
        }
    }

    #[test]
    fn assemble_empty_preferences_keeps_provider_default() {
        // 空偏好：原样使用 base（ring 默认顺序 X25519/P-256/P-384）。
        let base = rustls::crypto::ring::default_provider();
        let p = assemble_kx_provider(&[], base, ring_map, "ring");
        assert_eq!(ring_names(&p), vec![0x001d, 0x0017, 0x0018]);
    }

    #[test]
    fn assemble_preserves_order_dedups_and_filters() {
        // 偏好顺序 P-256 → 重复 P-256 去重 → X25519；P-521/混合组在 ring 下被过滤。
        let base = rustls::crypto::ring::default_provider();
        let p = assemble_kx_provider(
            &[0x0017, 0x0017, 0x001d, 0x0019, 0x11ec, 0x11eb, 0x11ed],
            base,
            ring_map,
            "ring",
        );
        assert_eq!(ring_names(&p), vec![0x0017, 0x001d]);
    }

    #[test]
    fn assemble_unsupported_only_falls_back_to_base() {
        // 全部偏好都不被支持时回退 base（ring 默认三组），保证 QUIC 入站零回归。
        let base = rustls::crypto::ring::default_provider();
        let p = assemble_kx_provider(&[0x0019, 0x11ed], base, ring_map, "ring");
        assert_eq!(ring_names(&p), vec![0x001d, 0x0017, 0x0018]);
    }

    #[cfg(not(feature = "rustls-aws-lc-rs"))]
    #[test]
    fn ring_map_covers_classic_groups_only() {
        use super::ring_kx_group_for_id;
        assert!(ring_kx_group_for_id(0x0017).is_some());
        assert!(ring_kx_group_for_id(0x0018).is_some());
        assert!(ring_kx_group_for_id(0x001d).is_some());
        assert!(ring_kx_group_for_id(0x0019).is_none());
        assert!(ring_kx_group_for_id(0x11ec).is_none());
        assert!(ring_kx_group_for_id(0x11eb).is_none());
        assert!(ring_kx_group_for_id(0x11ed).is_none());
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[test]
    fn aws_map_covers_hybrid_groups_but_not_p521_or_11ed() {
        use super::aws_kx_group_for_id;
        assert!(aws_kx_group_for_id(0x0017).is_some());
        assert!(aws_kx_group_for_id(0x0018).is_some());
        assert!(aws_kx_group_for_id(0x001d).is_some());
        // aws-lc-rs 覆盖两个 ML-KEM 混合组。
        assert!(aws_kx_group_for_id(0x11ec).is_some());
        assert!(aws_kx_group_for_id(0x11eb).is_some());
        // 但仍不含纯 P-521 与 P-384+ML-KEM1024。
        assert!(aws_kx_group_for_id(0x0019).is_none());
        assert!(aws_kx_group_for_id(0x11ed).is_none());
    }

    #[cfg(feature = "rustls-p521")]
    #[test]
    fn p521_feature_maps_explicit_0x0019() {
        // 显式偏好 P-521 时，组合 provider 只保留自定义 P-521 组（按偏好顺序）。
        let p = super::build_kx_provider(&[0x0019]);
        assert_eq!(ring_names(&p), vec![0x0019]);

        // 空偏好不主动加入 P-521：仍回退 base 默认组，保证默认行为零回归。
        let p_empty = super::build_kx_provider(&[]);
        let names_empty = ring_names(&p_empty);
        assert!(!names_empty.contains(&0x0019), "空偏好不应主动启用 P-521");
    }

    #[cfg(feature = "rustls-p521")]
    #[test]
    fn p521_feature_preserves_order_alongside_builtin() {
        // 偏好 X25519 → P-521 → P-256：内置组与自定义组可共存且保序、去重。
        let p = super::build_kx_provider(&[0x001d, 0x0019, 0x0017, 0x0019]);
        assert_eq!(ring_names(&p), vec![0x001d, 0x0019, 0x0017]);
    }

    /// TCP loopback 真实 rustls TLS1.3 握手：客户端与服务端 provider 都显式只含 P-521，
    /// 验证自定义 `SupportedKxGroup` 能被 rustls 选组路径选中并完成 ECDHE，
    /// 握手后协商组确为 secp521r1(0x0019)。绕开本机 QUIC/UDP 回环不稳定的问题。
    #[cfg(feature = "rustls-p521")]
    #[test]
    fn p521_tcp_loopback_rustls_handshake() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;

        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use rustls::{ClientConnection, ServerConnection, StreamOwned};

        // 运行时生成自签 ECDSA P-256 证书，客户端将其作为信任锚（无需外部证书文件）。
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost".to_string());
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = kp.serialize_der();

        let server_provider = super::build_kx_provider(&[0x0019]);
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(server_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert_der.clone())],
                    PrivateKeyDer::Pkcs8(key_der.into()),
                )
                .unwrap(),
        );

        let client_provider = super::build_kx_provider(&[0x0019]);
        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(CertificateDer::from(cert_der))
            .expect("add self-signed cert as trust anchor");
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(client_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        // 服务端线程：accept 后用 rustls 完成握手并回显。
        let server_handle = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(server_config).unwrap();
            let mut stream = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).unwrap();
            stream.write_all(&buf[..n]).unwrap();
            stream.flush().unwrap();
        });

        let client_tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let server_name = ServerName::try_from("localhost").unwrap().to_owned();
        let client_conn = ClientConnection::new(client_config, server_name).unwrap();
        let mut client_stream = StreamOwned::new(client_conn, client_tcp);

        client_stream.write_all(b"ping").unwrap();
        let mut buf = [0u8; 64];
        let n = client_stream.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");

        // 握手完成后协商组必须是自定义 P-521。
        let group = client_stream
            .conn
            .negotiated_key_exchange_group()
            .expect("握手完成后应已协商密钥交换组");
        assert_eq!(u16::from(group.name()), 0x0019);
        assert_eq!(
            client_stream.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );

        server_handle.join().unwrap();
    }

    /// 测试内构造一个仅用于 `issued_for` 的 ServerCert：key 字段不会被该方法使用，
    /// 但仍需合法的 Key 变体，故用 P-256 私钥填充。
    fn dummy_server_cert(issuer: Option<Issuer>) -> ServerCert {
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        ServerCert {
            chain: Vec::new(),
            key: Key::from_pkcs8(leaf_key.serialize_der().as_slice()).unwrap(),
            key_pkcs8: None,
            issuer,
        }
    }

    fn test_ca_issuer(build_chain: bool) -> Issuer {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec!["test-ca".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        Issuer {
            ca_der: ca_cert.der().to_vec(),
            ca: ca_cert,
            ca_key,
            build_chain,
            cache: Mutex::new(HashMap::new()),
        }
    }

    #[test]
    fn issued_for_returns_none_without_issuer_or_empty_sni() {
        let server = dummy_server_cert(None);
        assert!(server.issued_for(Some("example.com")).is_none());
        assert!(server.issued_for(None).is_none());

        let server = dummy_server_cert(Some(test_ca_issuer(false)));
        assert!(server.issued_for(Some("")).is_none());
        assert!(server.issued_for(None).is_none());
    }

    #[test]
    fn issued_for_signs_leaf_caches_by_sni_and_optionally_appends_ca() {
        let server = dummy_server_cert(Some(test_ca_issuer(false)));

        // 首次按 SNI 签发，build_chain=false 时链中只有叶证书。
        let leaf = server
            .issued_for(Some("example.com"))
            .expect("应签发叶证书");
        assert_eq!(leaf.chain.len(), 1);

        // 同一 SNI 命中缓存，返回同一 Arc。
        let again = server.issued_for(Some("example.com")).unwrap();
        assert!(Arc::ptr_eq(&leaf, &again), "同 SNI 应命中缓存");

        // 不同 SNI 签发不同证书。
        let other = server.issued_for(Some("other.example")).unwrap();
        assert!(!Arc::ptr_eq(&leaf, &other));

        // build_chain=true 时叶证书后追加 CA 证书。
        let chained = dummy_server_cert(Some(test_ca_issuer(true)));
        let leaf_with_ca = chained.issued_for(Some("chain.example")).unwrap();
        assert_eq!(leaf_with_ca.chain.len(), 2, "build_chain=true 应追加 CA");
    }
}
