//! Serve a certificate loaded from `tlsSettings.certificates[]` (PEM chain + key).
//!
//! Real REALITY clients never validate against a CA, so they use the per-connection
//! ed25519/HMAC certificate. Plain `security: "tls"` peers do validate, so the
//! configured certificate must be served verbatim and CertificateVerify must be
//! signed by its own key (ECDSA P-256 / RSA-PSS / Ed25519).

use std::io;
use std::sync::Arc;

use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, RsaKeyPair};
use ring::{rand as ring_rand, signature};

pub struct ServerCert {
    /// Leaf first, intermediates after (TLS sends the chain in this order).
    pub chain: Vec<Vec<u8>>,
    key: Key,
}

enum Key {
    Ed25519(Ed25519KeyPair),
    Ecdsa(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

impl ServerCert {
    pub fn load(cert_path: &str, key_path: &str) -> io::Result<Arc<ServerCert>> {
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
                // Try Ed25519 (PKCS#8 v1 with OID 1.3.101.112), then ECDSA P-256, then RSA.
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
                // raw ed25519 seed
                Key::Ed25519(
                    Ed25519KeyPair::from_seed_unchecked(key_der.secret_der()).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("ed25519 seed: {e}"))
                    })?,
                )
            }
        };
        Ok(Arc::new(ServerCert { chain, key }))
    }

    /// `(scheme_id, signature)` for a CertificateVerify over `message`.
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
