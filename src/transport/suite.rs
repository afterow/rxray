//! TLS 1.3 的加密套件。
//!
//! 记录层与密钥调度都由协商出的套件参数化：
//! SHA-256 类套件的 PRK / transcript 哈希是 32 字节，
//! `TLS_AES_256_GCM_SHA384` 则是 48 字节，记录层密码为 AES-128-GCM / AES-256-GCM
//! / ChaCha20-Poly1305。每个 HKDF 标签、Finished MAC 与 transcript 摘要都
//! 必须跟随套件的哈希函数，否则两端会派生出不同的
//! 密钥（症状是 `record decrypt failed` 或 `finished mismatch`）。

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead as _, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha384};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
}

impl Suite {
    /// 官方客户端（Go 的 `crypto/tls`，也就是 Xray）按这个顺序
    /// 提供这三个套件，因此我们通告完全相同的列表。
    pub(crate) const CLIENT_ORDER: [Suite; 3] = [
        Suite::Aes128GcmSha256,
        Suite::Aes256GcmSha384,
        Suite::Chacha20Poly1305Sha256,
    ];

    /// 服务端偏好顺序 —— 与 Go `crypto/tls` 的默认套件表一致，
    /// 它以 `TLS_AES_128_GCM_SHA256` 开头。
    pub(crate) const SERVER_ORDER: [Suite; 3] = [
        Suite::Aes128GcmSha256,
        Suite::Aes256GcmSha384,
        Suite::Chacha20Poly1305Sha256,
    ];

    pub(crate) const fn id(self) -> u16 {
        match self {
            Suite::Aes128GcmSha256 => 0x1301,
            Suite::Aes256GcmSha384 => 0x1302,
            Suite::Chacha20Poly1305Sha256 => 0x1303,
        }
    }

    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Suite::Aes128GcmSha256),
            0x1302 => Some(Suite::Aes256GcmSha384),
            0x1303 => Some(Suite::Chacha20Poly1305Sha256),
            _ => None,
        }
    }

    /// transcript 哈希 / HKDF PRK / Finished `verify_data` 的长度。
    pub(crate) const fn hash_len(self) -> usize {
        match self {
            Suite::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    pub(crate) const fn key_len(self) -> usize {
        match self {
            Suite::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }

    pub(crate) fn transcript_hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Suite::Aes256GcmSha384 => {
                let mut h = Sha384::new();
                h.update(data);
                h.finalize().to_vec()
            }
            _ => {
                let mut h = Sha256::new();
                h.update(data);
                h.finalize().to_vec()
            }
        }
    }

    pub(crate) fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Suite::Aes256GcmSha384 => {
                let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
                prk.to_vec()
            }
            _ => {
                let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
                prk.to_vec()
            }
        }
    }

    /// RFC 8446 7.1 的 HKDF-Expand-Label。`secret` 已经是 PRK，因此
    /// 直接进 HKDF-Expand（`from_prk`），不再走一次 Extract。
    pub(crate) fn expand_label(
        self,
        secret: &[u8],
        label: &str,
        context: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let full = format!("tls13 {label}");
        let mut info = Vec::with_capacity(full.len() + context.len() + 5);
        info.extend_from_slice(&(len as u16).to_be_bytes()); // RFC 8446 HkdfLabel: uint16 length
        info.push(full.len() as u8);
        info.extend_from_slice(full.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);

        let mut out = vec![0u8; len];
        match self {
            Suite::Aes256GcmSha384 => {
                let hk = Hkdf::<Sha384>::from_prk(secret).expect("hkdf prk");
                hk.expand(&info, &mut out).expect("hkdf expand");
            }
            _ => {
                let hk = Hkdf::<Sha256>::from_prk(secret).expect("hkdf prk");
                hk.expand(&info, &mut out).expect("hkdf expand");
            }
        }
        out
    }
}

/// 记录层 AEAD，由套件决定。
// 变体尺寸差异只是不同 AEAD/密钥类型的内联缓冲，Box 化会改变热路径上的取用方式，
// 这里保持直译。
#[allow(clippy::large_enum_variant)]
pub(crate) enum RecordAead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl RecordAead {
    pub(crate) fn new(suite: Suite, key: &[u8]) -> Self {
        match suite {
            Suite::Aes128GcmSha256 => {
                RecordAead::Aes128(Aes128Gcm::new(GenericArray::from_slice(key)))
            }
            Suite::Aes256GcmSha384 => {
                RecordAead::Aes256(Aes256Gcm::new(GenericArray::from_slice(key)))
            }
            Suite::Chacha20Poly1305Sha256 => {
                RecordAead::ChaCha(ChaCha20Poly1305::new(GenericArray::from_slice(key)))
            }
        }
    }

    pub(crate) fn encrypt(&self, nonce: &[u8; 12], data: &[u8], aad: &[u8]) -> Vec<u8> {
        match self {
            RecordAead::Aes128(c) => c
                .encrypt(GenericArray::from_slice(nonce), Payload { msg: data, aad })
                .expect("tls encrypt"),
            RecordAead::Aes256(c) => c
                .encrypt(GenericArray::from_slice(nonce), Payload { msg: data, aad })
                .expect("tls encrypt"),
            RecordAead::ChaCha(c) => c
                .encrypt(GenericArray::from_slice(nonce), Payload { msg: data, aad })
                .expect("tls encrypt"),
        }
    }

    pub(crate) fn decrypt(&self, nonce: &[u8; 12], data: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        match self {
            RecordAead::Aes128(c) => c
                .decrypt(GenericArray::from_slice(nonce), Payload { msg: data, aad })
                .ok(),
            RecordAead::Aes256(c) => c
                .decrypt(GenericArray::from_slice(nonce), Payload { msg: data, aad })
                .ok(),
            RecordAead::ChaCha(c) => c
                .decrypt(GenericArray::from_slice(nonce), Payload { msg: data, aad })
                .ok(),
        }
    }
}
