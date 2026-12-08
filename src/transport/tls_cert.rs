//! 提供从 `tlsSettings.certificates[]` 加载的证书（PEM 链 + 私钥）。
//!
//! 真正的 REALITY 客户端从不做 CA 校验，因此用按连接生成的
//! ed25519/HMAC 证书。普通 `security: "tls"` 的对端会校验，
//! 所以配置里的证书必须原样下发，CertificateVerify 必须
//! 用它自己的私钥签名（ECDSA P-256 / RSA-PSS / Ed25519）。

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, RsaKeyPair};
use ring::{rand as ring_rand, signature};

pub struct ServerCert {
    /// 叶子证书在前，中间证书在后（TLS 按此顺序发送证书链）。
    pub chain: Vec<Vec<u8>>,
    key: Key,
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
