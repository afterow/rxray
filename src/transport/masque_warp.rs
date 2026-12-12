//! masque 的 `warp`：客户端证书 + 对端公钥钉扎（官方 `transport/internet/masque/warp.go`）。
//!
//! WARP 的接入方式是 mTLS：客户端必须拿一张由自己 ECDSA P-256 私钥签出的自签证书
//! 参与握手，服务端则只回一张固定公钥的证书，客户端按 **SPKI 原始字节**（不是哈希、
//! 也不是整张证书）比对。官方在 `tls.Config` 上做三件事：
//!
//! 1. `GetClientCertificate` 返回那张自签证书；
//! 2. 若没开 `InsecureSkipVerify`，先 `x509.ParsePKIXPublicKey(publicKey)` 确认配置里的
//!    公钥可解析，然后强制 `InsecureSkipVerify = true`；
//! 3. 用 `VerifyPeerCertificate` 取代链校验：叶证书的 `RawSubjectPublicKeyInfo` 必须
//!    等于配置里的 `publicKey`，否则报 `the WARP endpoint's key doesn't match "publicKey"`。
//!
//! 证书模板的细节也照抄：随机 128 位序列号、`NotBefore = now-1h`、`NotAfter = now+24h`、
//! 无 SAN、主体与签发者同一个模板（自签）。

use rcgen::{CertificateParams, DistinguishedName, KeyPair, RemoteKeyPair, SignatureAlgorithm};

/// 一张 WARP 客户端证书与配套材料。
#[derive(Debug)]
pub struct WarpCert {
    /// 自签证书 DER（握手时原样发出）。
    pub cert_der: Vec<u8>,
    /// 同一把私钥的 PKCS#8 DER（rustls 的 `PrivateKeyDer` 要这个）。
    pub pkcs8_der: Vec<u8>,
    /// 本端公钥的 SPKI DER（仅诊断/测试用）。
    pub spki_der: Vec<u8>,
}

struct RingRemote {
    key: ring::signature::EcdsaKeyPair,
    public: Vec<u8>,
}

impl RemoteKeyPair for RingRemote {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        // X.509 里的 ECDSA 签名是 ASN.1 DER 编码，不是固定 64 字节。
        self.key
            .sign(&ring::rand::SystemRandom::new(), msg)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RingUnspecified)
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// 去 PEM 头尾，返回 base64 正文；不像 PEM 就原样返回。
fn pem_body(s: &str) -> String {
    if !s.contains("-----BEGIN") {
        return s.to_string();
    }
    let mut out = String::new();
    let mut inside = false;
    for line in s.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN") {
            inside = true;
            continue;
        }
        if l.starts_with("-----END") {
            break;
        }
        if inside {
            out.push_str(l);
        }
    }
    out
}

fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| format!("neither PEM nor base64 > {e}"))
}

/// 取 PKCS#8 的 `(version, AlgorithmIdentifier, privateKey OCTET STRING 内容)`；
/// 顶层不是 `SEQUENCE{INTEGER, SEQUENCE, OCTET STRING}` 就返回 `None`。
fn pkcs8_parts(der: &[u8]) -> Option<(u64, Vec<u8>, Vec<u8>)> {
    let body = der_body(der, 0x30)?;
    let (version, rest) = take_integer(body)?;
    let (alg, rest) = take_tlv(rest, 0x30)?;
    let (secret, _) = take_tlv(rest, 0x04)?;
    Some((version, alg.to_vec(), secret.to_vec()))
}

fn der_body(der: &[u8], tag: u8) -> Option<&[u8]> {
    if der.first() != Some(&tag) {
        return None;
    }
    let (len, start) = der_len_at(der, 1)?;
    if start + len > der.len() {
        return None;
    }
    Some(&der[start..start + len])
}

/// 返回 `(内容长度, 内容起始偏移)`。
fn der_len_at(der: &[u8], at: usize) -> Option<(usize, usize)> {
    let first = *der.get(at)? as usize;
    if first < 0x80 {
        return Some((first, at + 1));
    }
    let n = first & 0x7f;
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | *der.get(at + 1 + i)? as usize;
    }
    Some((len, at + 1 + n))
}

fn take_tlv(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    if data.first() != Some(&tag) {
        return None;
    }
    let (len, start) = der_len_at(data, 1)?;
    if start + len > data.len() {
        return None;
    }
    Some((&data[..start + len], &data[start + len..]))
}

fn take_integer(data: &[u8]) -> Option<(u64, &[u8])> {
    let (tlv, rest) = take_tlv(data, 0x02)?;
    let (len, start) = der_len_at(tlv, 1)?;
    let bytes = &tlv[start..];
    if bytes.len() != len || len > 8 {
        return None;
    }
    let mut v = 0u64;
    for b in bytes {
        v = (v << 8) | *b as u64;
    }
    Some((v, rest))
}

fn wrap_pkcs8_v0(alg: &[u8], secret: &[u8]) -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend_from_slice(alg);
    body.push(0x04);
    body.extend_from_slice(&der_len(secret.len()));
    body.extend_from_slice(secret);
    let mut out = vec![0x30];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(&body);
    out
}

/// SEC1 `ECPrivateKey` 包成 PKCS#8：`SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING }`。
fn sec1_to_pkcs8(sec1: &[u8]) -> Vec<u8> {
    const ALG: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    let mut body = Vec::new();
    body.extend_from_slice(&[0x02, 0x01, 0x00]); // version 0
    body.extend_from_slice(ALG);
    body.push(0x04); // OCTET STRING
    body.extend_from_slice(&der_len(sec1.len()));
    body.extend_from_slice(sec1);
    let mut out = vec![0x30];
    let mut len = der_len(body.len());
    out.append(&mut len);
    out.extend_from_slice(&body);
    out
}

/// DER 长度编码（短/长两种形式）。
fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let bytes: Vec<u8> = (0..8)
        .rev()
        .map(|i| ((n >> (8 * i)) & 0xff) as u8)
        .skip_while(|b| *b == 0)
        .collect();
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend_from_slice(&bytes);
    out
}

/// 拼一把 P-256 公钥的 SPKI DER（与证书里的 `SubjectPublicKeyInfo` 同形）。
fn spki_der(point: &[u8]) -> Vec<u8> {
    const ALG: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    let mut body = Vec::new();
    body.extend_from_slice(ALG);
    body.push(0x03); // BIT STRING
    body.extend_from_slice(&der_len(point.len() + 1));
    body.push(0x00); // unused bits
    body.extend_from_slice(point);
    let mut out = vec![0x30];
    let mut len = der_len(body.len());
    out.append(&mut len);
    out.extend_from_slice(&body);
    out
}

impl WarpCert {
    /// 官方 `warpCertificate`：从 `privateKey` 造自签证书。
    pub fn from_private_key(private_key: &str) -> Result<Self, String> {
        let der = b64_decode(&pem_body(private_key.trim()))?;
        // 官方接受 PKCS#8 与 SEC1；ring 只吃 **v0** 的 PKCS#8，所以两种情况都
        // 归一化成 v0（v2 里的公钥/属性这些额外字段对签名没用）。
        let pkcs8 = match pkcs8_parts(&der) {
            Some((version, alg, secret)) => {
                if version == 0 && der[0] == 0x30 {
                    der.clone()
                } else {
                    wrap_pkcs8_v0(&alg, &secret)
                }
            }
            None => sec1_to_pkcs8(&der),
        };
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|e| format!("the WARP private key is not an ECDSA key: {e}"))?;
        use ring::signature::KeyPair as _;
        let public = key.public_key().as_ref().to_vec();
        let spki = spki_der(&public);
        let key_pair = KeyPair::from_remote(Box::new(RingRemote { key, public }))
            .map_err(|e| format!("rcgen: remote key pair: {e}"))?;

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "warp");
        params.distinguished_name = dn;
        params.not_before = time_ymdhms(now_unix() - 3600);
        params.not_after = time_ymdhms(now_unix() + 24 * 3600);
        // 官方用 128 位随机序列号。
        let mut serial = [0u8; 16];
        {
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut serial);
        }
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("rcgen: self signed: {e}"))?;
        Ok(Self {
            cert_der: cert.der().to_vec(),
            pkcs8_der: pkcs8,
            spki_der: spki,
        })
    }
}

impl WarpCert {
    /// 握手签名用的句柄（ring 的 ECDSA P-256，签名输出 ASN.1 DER）。
    pub fn signer(&self) -> Result<ring::signature::EcdsaKeyPair, String> {
        ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &self.pkcs8_der,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|e| format!("the WARP private key is not an ECDSA key: {e}"))
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 秒 → `rcgen` 用的 `OffsetDateTime`。
fn time_ymdhms(secs: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(secs)
}

/// 官方第 3 步的比对：叶证书 `RawSubjectPublicKeyInfo` 是否等于配置里的 `publicKey`。
/// 返回 `false` 时调用方报 `the WARP endpoint's key doesn't match "publicKey"`。
pub fn leaf_spki_matches(leaf_der: &[u8], expected_spki: &[u8]) -> bool {
    use x509_parser::prelude::*;
    let Ok((_, cert)) = X509Certificate::from_der(leaf_der) else {
        return false;
    };
    cert.tbs_certificate.subject_pki.raw == expected_spki
}

/// 解析 `publicKey`（PEM 或 base64 的 PKIX DER），官方 `parseWarpPublicKey` 的等价物。
pub fn parse_public_key(public_key: &str) -> Result<Vec<u8>, String> {
    let der = b64_decode(&pem_body(public_key.trim()))?;
    use x509_parser::prelude::*;
    // 只要能被 x509-parser 当 SPKI 解出来就算合法（官方用 Go 的 ParsePKIXPublicKey）。
    SubjectPublicKeyInfo::from_der(&der)
        .map(|_| der.clone())
        .map_err(|_| "not a PKIX public key".to_string())
}

/// rustls 侧的对端校验：跳过链校验，只钉 SPKI（等价官方 `InsecureSkipVerify` + `VerifyPeerCertificate`）。
pub struct WarpSpkiVerifier {
    pub expected: Vec<u8>,
    pub provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
}

impl std::fmt::Debug for WarpSpkiVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WarpSpkiVerifier")
    }
}

impl rustls::client::danger::ServerCertVerifier for WarpSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !leaf_spki_matches(end_entity.as_ref(), &self.expected) {
            return Err(rustls::Error::General(
                "the WARP endpoint's key doesn't match \"publicKey\"".into(),
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 生成一把 P-256 私钥并导出 PKCS#8 DER（测试里当 `privateKey` 用）。
    fn sample_key() -> (Vec<u8>, String) {
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &rng,
        )
        .unwrap();
        let der = doc.as_ref().to_vec();
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        (der, b64)
    }

    #[test]
    fn builds_self_signed_cert_from_pkcs8_base64() {
        let (_, b64) = sample_key();
        let w = WarpCert::from_private_key(&b64).unwrap();
        use x509_parser::prelude::*;
        let (_, cert) = X509Certificate::from_der(&w.cert_der).unwrap();
        // 自签：主体 == 签发者。
        assert_eq!(cert.tbs_certificate.subject, cert.tbs_certificate.issuer);
        // 有效期：NotBefore 约 now-1h，NotAfter 约 now+24h。
        let now = now_unix();
        assert!((cert.validity().not_after.timestamp() - now - 86400).abs() < 120);
        assert!((now - cert.validity().not_before.timestamp() - 3600).abs() < 120);
        // 证书里的 SPKI 必须等于我们自己拼的那份。
        assert!(leaf_spki_matches(&w.cert_der, &w.spki_der));
    }

    #[test]
    fn accepts_pem_private_key() {
        let (der, _) = sample_key();
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----");
        let w = WarpCert::from_private_key(&pem).unwrap();
        assert!(!w.cert_der.is_empty());
    }

    #[test]
    fn rejects_garbage_private_key() {
        assert!(WarpCert::from_private_key("not a key").is_err());
    }

    #[test]
    fn pin_compare_is_exact() {
        let (_, a) = sample_key();
        let (_, b) = sample_key();
        let wa = WarpCert::from_private_key(&a).unwrap();
        let wb = WarpCert::from_private_key(&b).unwrap();
        assert!(leaf_spki_matches(&wa.cert_der, &wa.spki_der));
        assert!(!leaf_spki_matches(&wa.cert_der, &wb.spki_der));
        // 官方就是裸比对字节，不做哈希。
        assert!(!leaf_spki_matches(&wa.cert_der, &wa.cert_der[..1]));
    }

    #[test]
    fn public_key_parser_rejects_junk() {
        assert!(parse_public_key("junk").is_err());
        let (_, b) = sample_key();
        let w = WarpCert::from_private_key(&b).unwrap();
        assert_eq!(
            parse_public_key(&encode_b64(&w.spki_der)).unwrap(),
            w.spki_der
        );
    }

    fn encode_b64(data: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    #[test]
    fn pem_body_strips_headers_and_keeps_content() {
        // 非 PEM 原样返回。
        assert_eq!(pem_body("plain-base64"), "plain-base64");
        // 标准 PEM：去掉 BEGIN/END 行并拼接正文。
        let pem = "-----BEGIN PRIVATE KEY-----\nABC\nDEF\n-----END PRIVATE KEY-----\n";
        assert_eq!(pem_body(pem), "ABCDEF");
        // 带前后空白与 CRLF。
        let pem2 = "  -----BEGIN X-----\r\n  Q1  \r\n Q2\r\n-----END X-----\r\n";
        assert_eq!(pem_body(pem2), "Q1Q2");
        // 只有 BEGIN 没有 END：正文行全部保留。
        assert_eq!(pem_body("-----BEGIN X-----\nONLY"), "ONLY");
    }

    #[test]
    fn b64_decode_handles_trim_and_errors() {
        assert_eq!(b64_decode("AAEC").unwrap(), vec![0x00, 0x01, 0x02]);
        // 前后空白被 trim。
        assert_eq!(b64_decode("  AAEC\n").unwrap(), vec![0x00, 0x01, 0x02]);
        // 非法 base64 返回 Err；空串解码为空 Vec。
        assert!(b64_decode("!!!notb64").is_err());
        assert!(b64_decode("").unwrap().is_empty());
    }

    #[test]
    fn der_len_at_short_long_and_invalid() {
        // 短形式：首字节 <0x80，长度即该字节，内容起始 at+1。
        assert_eq!(der_len_at(&[0x05, 0x00], 0), Some((5, 1)));
        // 长形式：0x82 表示后续 2 字节长度。
        assert_eq!(der_len_at(&[0x82, 0x01, 0x00], 0), Some((256, 3)));
        // 0x80（n=0）与 n>4 非法。
        assert_eq!(der_len_at(&[0x80], 0), None);
        assert_eq!(der_len_at(&[0x85, 0, 0, 0, 0, 0], 0), None);
        // 长形式长度字节不足、at 越界。
        assert_eq!(der_len_at(&[0x82, 0x01], 0), None);
        assert_eq!(der_len_at(&[0x05], 5), None);
    }

    #[test]
    fn der_len_encodes_short_and_long() {
        assert_eq!(der_len(0), vec![0x00]);
        assert_eq!(der_len(127), vec![0x7F]);
        assert_eq!(der_len(128), vec![0x81, 0x80]);
        assert_eq!(der_len(256), vec![0x82, 0x01, 0x00]);
        // 与 der_len_at 往返一致。
        for n in [0usize, 1, 127, 128, 255, 256, 65535, 65536, 1 << 20] {
            let enc = der_len(n);
            let (decoded, start) = der_len_at(&enc, 0).unwrap();
            assert_eq!(decoded, n);
            assert_eq!(start, enc.len());
        }
    }

    #[test]
    fn der_body_and_tlv_parsing() {
        // der_body：tag 匹配取内容；tag 不符、长度越界返回 None。
        let der = [0x30, 0x03, 0x01, 0x02, 0x03];
        assert_eq!(der_body(&der, 0x30), Some(&[0x01, 0x02, 0x03][..]));
        assert_eq!(der_body(&der, 0x02), None);
        assert_eq!(der_body(&[0x30, 0x05, 0x01], 0x30), None);
        // take_tlv：返回完整 TLV 与剩余；tag 不符/截断返回 None。
        let data = [0x02, 0x01, 0x07, 0xAA, 0xBB];
        let (tlv, rest) = take_tlv(&data, 0x02).unwrap();
        assert_eq!(tlv, &[0x02, 0x01, 0x07]);
        assert_eq!(rest, &[0xAA, 0xBB]);
        assert!(take_tlv(&data, 0x04).is_none());
        assert!(take_tlv(&[0x02, 0x05, 0x01], 0x02).is_none());
        // take_integer：正常整数与剩余；非 INTEGER、超长返回 None。
        let (v, rest) = take_integer(&[0x02, 0x01, 0x05, 0x99]).unwrap();
        assert_eq!(v, 5);
        assert_eq!(rest, &[0x99]);
        assert!(take_integer(&[0x04, 0x01, 0x05]).is_none());
        assert!(take_integer(&[0x02, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn pkcs8_wrappers_roundtrip_through_parts() {
        let alg = [0x30, 0x03, 0x01, 0x02, 0x03]; // 任意 AlgorithmIdentifier TLV 占位
        let secret = [0xAA, 0xBB, 0xCC];
        // wrap_pkcs8_v0：version=0，alg 原样、secret 包进 OCTET STRING。
        let wrapped = wrap_pkcs8_v0(&alg, &secret);
        let (version, got_alg, got_secret) = pkcs8_parts(&wrapped).unwrap();
        assert_eq!(version, 0);
        assert_eq!(got_alg, alg);
        assert_eq!(der_body(&got_secret, 0x04).unwrap(), secret);
        // sec1_to_pkcs8：固定 P-256 ALG，secret 为原始 SEC1 字节。
        let sec1 = [0x04, 0x20, 0x01, 0x02];
        let pk8 = sec1_to_pkcs8(&sec1);
        let (version, got_alg, got_secret) = pkcs8_parts(&pk8).unwrap();
        assert_eq!(version, 0);
        assert_eq!(der_body(&got_secret, 0x04).unwrap(), sec1);
        assert!(got_alg.starts_with(&[0x30, 0x13]));
        // spki_der 可被 x509-parser 当 SPKI 解析，BIT STRING 内容为原始点字节。
        let point = [0x04u8; 65];
        let spki = spki_der(&point);
        use x509_parser::prelude::*;
        let (_, parsed) = SubjectPublicKeyInfo::from_der(&spki).unwrap();
        assert_eq!(&parsed.subject_public_key.data[..], &point[..]);
    }

    #[test]
    fn pkcs8_parts_rejects_malformed() {
        // 顶层不是 SEQUENCE。
        assert!(pkcs8_parts(&[0x04, 0x01, 0x00]).is_none());
        // SEQUENCE 内缺 INTEGER version。
        assert!(pkcs8_parts(&[0x30, 0x03, 0x30, 0x01, 0x00]).is_none());
        // 空输入。
        assert!(pkcs8_parts(&[]).is_none());
    }

    #[test]
    fn time_ymdhms_maps_seconds() {
        assert_eq!(time_ymdhms(0).unix_timestamp(), 0);
        assert_eq!(time_ymdhms(1_700_000_000).unix_timestamp(), 1_700_000_000);
    }
}
