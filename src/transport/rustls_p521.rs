//! 可选 feature `rustls-p521`：用 `p521` crate 为 rustls 服务端实现 P-521（secp521r1，0x0019）ECDHE 组。
//!
//! rustls 自带的 ring 与 aws-lc-rs provider 都不提供 P-521 密钥交换组（两者的
//! `NamedGroup` 覆盖均止于 P-384 与 X25519/混合组）。本模块以自定义
//! [`SupportedKxGroup`] 补齐纯 P-521：仅当 `curvePreferences` 显式包含 `0x0019`
//! 时才会被 [`super::tls_cert::build_kx_provider`] 映射进 `CryptoProvider.kx_groups`，
//! 默认构建（不启用本 feature）零影响。
//!
//! 实现复用自研 TCP TLS 栈已在用的 `p521` 0.14.1（纯 Rust，无 C 编译），
//! 密钥交换语义与 `src/transport/tls13_server.rs` 中的 P-521 ECDHE 完全一致：
//! 对端公钥为 SEC1 未压缩点（首字节 `0x04`，共 133 字节），共享密钥为 66 字节原始 X 坐标。

use std::fmt;

use p521::ecdh::EphemeralSecret;
use p521::elliptic_curve::Generate;
use p521::{PublicKey, Sec1Point};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};

/// 自定义 P-521 密钥交换组（无状态，仅作 rustls 选组入口）。
#[derive(Debug)]
pub(crate) struct P521KxGroup;

/// 供 `tls_cert` 组合进 `CryptoProvider.kx_groups` 的静态实例。
pub(crate) static P521_KX_GROUP: &dyn SupportedKxGroup = &P521KxGroup;

impl SupportedKxGroup for P521KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let secret = EphemeralSecret::generate();
        // SEC1 未压缩点：0x04 || X(66) || Y(66)，共 133 字节。
        let public_key = Sec1Point::from(secret.public_key()).as_ref().to_vec();
        Ok(Box::new(P521KeyExchange { secret, public_key }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    /// P-521 是 ECDHE 曲线而非 FFDHE 组，显式返回 `None`，避免默认实现的
    /// `FfdheGroup::from_named_group` 查找（该曲线本就无 FFDHE 映射）。
    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

/// 一次进行中的 P-521 ECDHE 密钥交换：持有本方临时私钥与已编码公钥。
struct P521KeyExchange {
    secret: EphemeralSecret,
    public_key: Vec<u8>,
}

impl ActiveKeyExchange for P521KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        // 先做曲线点解析校验：非法长度/非曲线点统一映射为 rustls 的对端行为错误，
        // 与 ring 模板 `PeerMisbehaved::InvalidKeyShare` 的处理口径一致。
        let peer_public = PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let shared = self.secret.diffie_hellman(&peer_public);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

impl fmt::Debug for P521KeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P521KeyExchange")
            .field("group", &NamedGroup::secp521r1)
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_name_is_secp521r1() {
        assert_eq!(P521_KX_GROUP.name(), NamedGroup::secp521r1);
        assert_eq!(u16::from(P521_KX_GROUP.name()), 0x0019);
    }

    #[test]
    fn start_yields_133_byte_uncompressed_point() {
        let kx = P521_KX_GROUP.start().expect("start P-521 kx");
        assert_eq!(kx.group(), NamedGroup::secp521r1);
        let pub_key = kx.pub_key();
        assert_eq!(pub_key.len(), 133, "P-521 SEC1 未压缩点应为 133 字节");
        assert_eq!(pub_key[0], 0x04, "未压缩点首字节必须为 0x04");
    }

    #[test]
    fn ecdh_roundtrip_matches_peer_secret() {
        // 服务端（rustls 自定义组）侧生成临时密钥对。
        let server_kx = P521_KX_GROUP.start().expect("start server kx");
        let server_pub = server_kx.pub_key().to_vec();

        // 模拟对端（客户端）用 p521 crate 生成自己的临时密钥对。
        let client_secret = EphemeralSecret::generate();
        let client_pub = Sec1Point::from(client_secret.public_key())
            .as_ref()
            .to_vec();

        // 客户端用服务端公钥算共享密钥。
        let server_pub_as_peer = PublicKey::from_sec1_bytes(&server_pub).expect("server pub valid");
        let client_shared = client_secret.diffie_hellman(&server_pub_as_peer);

        // 服务端用客户端公钥完成交换。
        let server_shared = server_kx.complete(&client_pub).expect("complete server kx");

        assert_eq!(
            server_shared.secret_bytes(),
            client_shared.raw_secret_bytes().as_slice(),
            "双方 ECDHE 共享密钥必须一致（66 字节原始 X 坐标）"
        );
        assert_eq!(server_shared.secret_bytes().len(), 66);
    }

    #[test]
    fn rejects_invalid_peer_public_key() {
        let kx = P521_KX_GROUP.start().expect("start kx");
        // 全零、首字节非 0x04，且长度不符，必须被拒绝而不是 panic。
        let bad = [0u8; 133];
        assert!(kx.complete(&bad).is_err(), "非法对端公钥应返回错误");

        let kx2 = P521_KX_GROUP.start().expect("start kx");
        assert!(kx2.complete(&[0x04, 1, 2, 3]).is_err(), "过短公钥应被拒绝");
    }
}
