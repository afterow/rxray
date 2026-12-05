//! REALITY 服务端的伪装证书。
//!
//! 官方行为（github.com/XTLS/REALITY `handshake_server_tls13.go`）：
//! * 每个进程生成一对新的 ed25519 密钥；
//! * 用该密钥签出一张自签证书；
//! * 每条连接都把证书的*签名字段*覆盖为
//!   `HMAC-SHA512(authKey, ed25519_public_key)`，这样任何掌握
//!   REALITY 共享密钥的客户端都能在没有 CA 的情况下认证服务端。
//!
//! 证书结构由 `rcgen` 生成（从不手工拼装），
//! 我们只替换末尾 64 字节签名，与上游完全一致。

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, RemoteKeyPair, SignatureAlgorithm,
};
use sha2::Sha512;

pub struct RealityCert {
    signing: SigningKey,
    template: Vec<u8>,
}

/// 适配层：让 `rcgen` 能为我们的 ed25519 密钥签证书，而不必
/// 把私钥材料暴露给它。
struct DalekRemote {
    signing: SigningKey,
    public: [u8; 32],
}

impl RemoteKeyPair for DalekRemote {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.signing.sign(msg).to_bytes().to_vec())
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

impl RealityCert {
    pub fn generate() -> Result<Self, String> {
        let signing = SigningKey::generate(&mut OsRng);
        let public = signing.verifying_key().to_bytes();

        let key_pair = KeyPair::from_remote(Box::new(DalekRemote {
            signing: signing.clone(),
            public,
        }))
        .map_err(|e| format!("rcgen: remote key pair: {e}"))?;

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "localhost");
        params.distinguished_name = dn;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("rcgen: self signed: {e}"))?;
        let template = cert.der().to_vec();
        if template.len() < 64 {
            return Err("rcgen: certificate too short".into());
        }
        Ok(Self { signing, template })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// 末尾签名字段携带 `HMAC-SHA512(authKey, pubkey)` 的证书。
    pub fn certificate(&self, auth_key: &[u8]) -> Vec<u8> {
        let mut der = self.template.clone();
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("hmac key");
        mac.update(&self.public_key());
        let tag = mac.finalize().into_bytes();
        let n = der.len();
        der[n - 64..].copy_from_slice(&tag[..64]);
        der
    }

    /// CertificateVerify 签名（对 TLS transcript 的真实 ed25519 签名）。
    pub fn sign_transcript(&self, message: &[u8]) -> Vec<u8> {
        self.signing.sign(message).to_bytes().to_vec()
    }

    #[allow(dead_code)]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::*;

    const AUTH_KEY: [u8; 32] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10,
    ];

    fn hmac_expected(auth: &[u8], public: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth).unwrap();
        mac.update(public);
        mac.finalize().into_bytes().to_vec()
    }

    #[test]
    fn certificate_is_parseable_and_carries_reality_signature() {
        let cert = RealityCert::generate().expect("generate cert");
        let der = cert.certificate(&AUTH_KEY);

        let (_, parsed) = X509Certificate::from_der(&der).expect("x509 parse");
        assert_eq!(
            parsed.public_key().algorithm.algorithm,
            x509_parser::oid_registry::OID_SIG_ED25519,
            "public key algorithm must be ed25519"
        );

        // SPKI 里携带的就是参与 HMAC 计算的同一份 ed25519 原始公钥。
        let raw = parsed.public_key().subject_public_key.data.to_vec();
        let expected_pub = cert.public_key();
        assert_eq!(raw[..], expected_pub, "spki raw key mismatch");

        // 末尾 64 字节 = HMAC-SHA512(authKey, pubkey)（上游 REALITY 方案）
        let sig = parsed.signature_value.as_ref();
        assert_eq!(sig.len(), 64);
        assert_eq!(sig, &hmac_expected(&AUTH_KEY, &raw)[..]);

        // 签名*不是*真的 ed25519 签名：这正是这套方案的关键。
        use ed25519_dalek::Signature;
        let real = Signature::from_slice(sig).unwrap();
        assert!(cert.verifying_key().verify_strict(&der, &real).is_err());
    }

    #[test]
    fn certificate_verify_signature_is_real_ed25519() {
        use ed25519_dalek::{Signature, Verifier};
        let cert = RealityCert::generate().unwrap();
        let msg = b"transcript-bytes";
        let sig_bytes = cert.sign_transcript(msg);
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        cert.verifying_key()
            .verify(msg, &sig)
            .expect("ed25519 CertificateVerify signature must verify");
    }

    #[test]
    fn auth_key_is_bound_to_certificate() {
        let cert = RealityCert::generate().unwrap();
        let a = cert.certificate(&AUTH_KEY);
        let mut other = AUTH_KEY;
        other[0] ^= 0xff;
        let b = cert.certificate(&other);
        assert_ne!(
            a[a.len() - 64..],
            b[b.len() - 64..],
            "cert must be per-connection"
        );
        // body（除签名以外的全部内容）是稳定的
        assert_eq!(a[..a.len() - 64], b[..b.len() - 64]);
    }
}
