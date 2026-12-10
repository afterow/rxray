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

/// ring provider 原生支持的 TLS 组 ID（与 `peer_verify::resolve_curve_names` 词表一致）。
const RING_KX_X25519: u16 = 0x001d;
const RING_KX_P256: u16 = 0x0017;
const RING_KX_P384: u16 = 0x0018;

/// 把已解析的曲线组 ID 映射到 ring provider 的 `SupportedKxGroup`，**保序、去重、过滤**。
///
/// ring 0.17 仅支持 X25519/P-256/P-384；P-521（0x0019）与 ML-KEM 混合组
/// （0x11ec/0x11eb/0x11ed）在 ring 下没有对应实现，会被过滤掉并由调用方告警。
fn ring_kx_groups_for_preferences(
    preferences: &[u16],
) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::ring::kx_group;
    let mut out: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    for id in preferences {
        let group: &'static dyn rustls::crypto::SupportedKxGroup = match *id {
            RING_KX_X25519 => kx_group::X25519,
            RING_KX_P256 => kx_group::SECP256R1,
            RING_KX_P384 => kx_group::SECP384R1,
            _ => continue,
        };
        // 同一 trait object 指针去重，避免偏好里重复写同一曲线。
        if !out.iter().any(|g| std::ptr::eq(*g, group)) {
            out.push(group);
        }
    }
    out
}

/// 建 QUIC/h3 用的 rustls 服务端配置；`usage` 为 AUTHORITY_ISSUE 时按 SNI 现场签叶证书，
/// 否则等价于原来的 `with_single_cert`。
///
/// `curve_groups` 是已解析的 TLS 组 ID（来自 `TlsSettings.curve_preferences`）。
/// 非空时按服务端偏好顺序定制 ring provider 的 `kx_groups`（rustls 服务端按该顺序与
/// 客户端求交集）；ring 不支持的组被忽略并告警，若过滤后为空则回退 ring 默认组，保证
/// QUIC/h3/masque/hysteria 入站零回归。P-521 与 ML-KEM 混合组需 aws-lc-rs provider，
/// 不在本方案（ring MVP）覆盖范围内。
pub fn rustls_server_config(
    cert_path: &str,
    key_path: &str,
    usage: Option<&str>,
    build_chain: bool,
    alpn: &[&str],
    curve_groups: &[u16],
) -> io::Result<rustls::ServerConfig> {
    let base = ServerCert::load_with_usage(cert_path, key_path, usage, build_chain)?;
    let ring_provider = rustls::crypto::ring::default_provider();
    let provider: Arc<rustls::crypto::CryptoProvider> = if curve_groups.is_empty() {
        Arc::new(ring_provider)
    } else {
        let kx_groups = ring_kx_groups_for_preferences(curve_groups);
        if kx_groups.is_empty() {
            eprintln!(
                "[tls] rustls/QUIC 服务端 curvePreferences={curve_groups:?} 均不被 ring provider 支持（P-521/ML-KEM 混合组需 aws-lc-rs），回退 ring 默认组"
            );
            Arc::new(ring_provider)
        } else {
            let supported: Vec<u16> = curve_groups
                .iter()
                .copied()
                .filter(|id| matches!(*id, RING_KX_X25519 | RING_KX_P256 | RING_KX_P384))
                .collect();
            let unsupported: Vec<u16> = curve_groups
                .iter()
                .copied()
                .filter(|id| !matches!(*id, RING_KX_X25519 | RING_KX_P256 | RING_KX_P384))
                .collect();
            if !unsupported.is_empty() {
                eprintln!(
                    "[tls] rustls/QUIC 服务端 ring provider 忽略不支持的曲线 {unsupported:?}（P-521/ML-KEM 混合组需 aws-lc-rs），实际按 {supported:?} 顺序选组"
                );
            }
            Arc::new(rustls::crypto::CryptoProvider {
                kx_groups,
                ..ring_provider
            })
        }
    };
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
mod tests {
    use super::ring_kx_groups_for_preferences;

    #[test]
    fn ring_kx_groups_maps_supported_ids_in_order() {
        // 服务端偏好顺序：P-256 → X25519 → P-384，映射后保持该顺序。
        let groups = ring_kx_groups_for_preferences(&[0x0017, 0x001d, 0x0018]);
        let names: Vec<u16> = groups.iter().map(|g| u16::from(g.name())).collect();
        assert_eq!(names, vec![0x0017, 0x001d, 0x0018]);
    }

    #[test]
    fn ring_kx_groups_dedup_and_filter_unsupported() {
        // 重复 P-256 去重；P-521(0x0019) 与 ML-KEM 混合组(0x11ec/0x11eb/0x11ed) 被过滤。
        let groups = ring_kx_groups_for_preferences(&[
            0x0017, 0x0017, 0x0019, 0x11ec, 0x11eb, 0x11ed, 0x001d,
        ]);
        let names: Vec<u16> = groups.iter().map(|g| u16::from(g.name())).collect();
        assert_eq!(names, vec![0x0017, 0x001d]);
    }

    #[test]
    fn ring_kx_groups_empty_for_unsupported_only() {
        // 只配 ring 不支持的组时返回空，由调用方回退默认 provider。
        assert!(ring_kx_groups_for_preferences(&[0x0019, 0x11ed]).is_empty());
        assert!(ring_kx_groups_for_preferences(&[]).is_empty());
    }
}
