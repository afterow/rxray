//! TLS 客户端校验：官方 26.11.9 的 `pinnedPeerCertSha256`(pcs) / `verifyPeerCertByName`(vcn)
//! 语义（`transport/internet/tls/config.go` 的 `verifyPeerCert`）。
//!
//! 官方在 26.11.9 已删除 `allowInsecure`，配置期直接报迁移错误；pcs 命中叶证书即放行，
//! 命中链上证书则把它当信任锚，再按 vcn 逐名做 `x509.Verify(DNSName=...)`。

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

/// 复刻 Go `x509.HostnameError` 的文案：`x509: certificate is valid for <SANs>, not <name>`；
/// 名字其实匹配时退回 `x509: certificate signed by unknown authority`（链验证失败）。
fn go_verify_text(der: &[u8], name: &str) -> String {
    use x509_parser::prelude::*;
    let ok = X509Certificate::from_der(der).ok().map(|(_, c)| c);
    if let Some(cert) = ok {
        // Go 先查有效期（链构建阶段就会报过期），文案带当前本地时间与证书 UTC 时刻。
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now < not_before {
            return format!(
                "x509: certificate has expired or is not yet valid: current time {} is before {}",
                go_rfc3339(now, true),
                go_rfc3339(not_before, false)
            );
        }
        if now > not_after {
            return format!(
                "x509: certificate has expired or is not yet valid: current time {} is after {}",
                go_rfc3339(now, true),
                go_rfc3339(not_after, false)
            );
        }
        let mut dns: Vec<String> = Vec::new();
        let mut ips: Vec<String> = Vec::new();
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for gn in &san.value.general_names {
                match gn {
                    GeneralName::DNSName(d) => dns.push(d.to_string()),
                    GeneralName::IPAddress(b) => {
                        let raw: &[u8] = b;
                        if raw.len() == 4 {
                            ips.push(
                                std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string(),
                            );
                        } else if raw.len() == 16 {
                            let mut oct = [0u8; 16];
                            oct.copy_from_slice(raw);
                            ips.push(std::net::Ipv6Addr::from(oct).to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        let matched = if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            ips.iter().any(|i| i == &ip.to_string())
        } else {
            dns.iter().any(|p| {
                p == name
                    || (p.starts_with("*.") && name.ends_with(&p[1..]) && name.len() > p.len() - 1)
            })
        };
        if !matched {
            // Go 只列同类型的候选名：DNS 名对不上时只列 DNS SAN（IP SAN 不进文案）。
            let listed = if name.parse::<std::net::IpAddr>().is_ok() {
                ips.clone()
            } else {
                dns.clone()
            };
            let names = if listed.is_empty() {
                "no names".to_string()
            } else {
                listed.join(", ")
            };
            return format!("x509: certificate is valid for {names}, not {name}");
        }
    }
    "x509: certificate signed by unknown authority".to_string()
}

/// Go `time.Time.Format(time.RFC3339)`：UTC 打 `Z`，本地时间打 `+08:00` 这类偏移。
#[cfg(unix)]
fn go_rfc3339(secs: i64, local: bool) -> String {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = secs as libc::time_t;
    let offset = if local {
        unsafe {
            libc::localtime_r(&t, &mut tm);
            tm.tm_gmtoff
        }
    } else {
        unsafe {
            libc::gmtime_r(&t, &mut tm);
        }
        0
    };
    let body = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    );
    if offset == 0 {
        return format!("{body}Z");
    }
    let (sign, off) = if offset < 0 {
        ('-', -offset)
    } else {
        ('+', offset)
    };
    format!("{body}{sign}{:02}:{:02}", off / 3600, (off % 3600) / 60)
}

/// Windows 没有 `localtime_r`/`tm_gmtoff`：统一按 UTC 打印（官方在本地时区会带
/// `+08:00` 偏移，这里只影响错误文案的可读性，不影响校验结论）。
#[cfg(not(unix))]
fn go_rfc3339(secs: i64, _local: bool) -> String {
    let dt =
        time::OffsetDateTime::from_unix_timestamp(secs).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

/// 官方 `errors.PrintRemovedFeatureError("allowInsecure", ...)` 的完整文案（含包前缀）。
pub const REMOVED_ALLOW_INSECURE: &str = "common/errors: The feature \"allowInsecure\" has been removed and \
migrated to \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn). Please update your config(s) \
according to release note and documentation.";

/// 复刻 Go `encoding/hex.DecodeString` 的错误文案。
pub fn decode_hex_go(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("encoding/hex: odd length hex string".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let mut v = 0u8;
        for b in pair {
            let d = match *b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                other => {
                    return Err(format!(
                        "encoding/hex: invalid byte: U+{:04X} '{}'",
                        other as u32, other as char
                    ))
                }
            };
            v = (v << 4) | d;
        }
        out.push(v);
    }
    Ok(out)
}

/// 客户端 TLS 校验策略（配置期解析产物）。
#[derive(Debug, Clone, Default)]
pub struct TlsClientPolicy {
    pub pcs: Vec<[u8; 32]>,
    pub vcn: Vec<String>,
    /// 用于「pin 到 CA 但没有 vcn」时需要校验的服务名。
    pub server_name: String,
    /// 系统根证书池：官方 `TLSConfig.Build` 的 `RootCAs` 始终是系统根，pcs/vcn 都为空时
    /// 用它走标准校验，vcn 没 pin 时拿它当 CAs。`with_system_roots*` 供测试注入。
    pub system_roots: Option<RootCertStore>,
    /// 官方 `fingerprint`（uTLS 指纹名，已转小写）。空/缺省表示不指定，
    /// 出站握手按官方默认发 Chrome 形态 ClientHello；`firefox` 会切 Firefox 形态。
    pub fingerprint: Option<String>,
    /// 解析后的 TLS 密钥交换组 ID（IANA 命名组）。空表示不覆盖默认组合
    /// （X25519MLKEM768 + X25519）。当前握手层显式支持 `curvep256`(0x0017)、
    /// `x25519`(0x001d) 与 `x25519mlkem768`(0x11ec)。
    pub curve_groups: Vec<u16>,
}

/// 把 `curvePreferences` 名字解析成 IANA 组 ID。
///
/// 词表严格照官方 v26.11.9 `transport/internet/tls/config.go` 的 `ParseCurveName`：
/// 只认 `curvep256`/`curvep384`/`curvep521`/`x25519`/`x25519mlkem768`/
/// `secp256r1mlkem768`/`secp384r1mlkem1024`（`strings.ToLower` 后查表），
/// **认不出的名字官方只 `errors.LogWarning` 然后跳过**，不报错也不落进配置
/// （实测 `curvePreferences: ["bogus"]` 官方 `-test` 仍是 `Configuration OK.`）。
/// 早期这里对未知名直接报错、还额外接受 `p-256` 一类别名，都与官方不一致，已按官方收掉。
///
/// 自研握手已实现 P-256/P-384（ring ECDH）、P-521（p521 crate ECDH）、X25519、
/// X25519MLKEM768、SecP256r1MLKEM768（0x11eb，ML-KEM768 + P-256 混合）与
/// SecP384r1MLKEM1024（0x11ed，ML-KEM1024 + P-384 混合）。
pub fn resolve_curve_names(names: &[String]) -> Result<Vec<u16>, String> {
    let mut out = Vec::with_capacity(names.len());
    for raw in names {
        // 官方 26.12.22 的 `ParseCurveName`（`transport/internet/tls/config.go`）：
        // 先用 `CurveMap()` 动态枚举 Go 支持的曲线名（`CurveID.String()` 全小写），
        // 再 `strings.ToLower(name)` 精确查表 —— **不 trim**，未命中的名字原样落到
        // `unsupported curve name: <原文>` 的 Warning 日志。
        let n = raw.to_ascii_lowercase();
        let id = match n.as_str() {
            // 官方 canonical：curvep256 = tls.CurveP256 = 0x0017。
            "curvep256" => 0x0017,
            "x25519" => 0x001d,
            "x25519mlkem768" => 0x11ec,
            // 官方 canonical：curvep384 = tls.CurveP384 = 0x0018（ring ECDH_P384）。
            "curvep384" => 0x0018,
            // 官方 canonical：curvep521 = tls.CurveP521 = 0x0019（ring 无 P-521 ECDH，用 p521 crate）。
            "curvep521" => 0x0019,
            // SecP256r1MLKEM768 = 0x11eb（IANA 4587）：ML-KEM768 + P-256 ECDH 混合。
            "secp256r1mlkem768" => 0x11eb,
            // SecP384r1MLKEM1024 = 0x11ed（IANA 4589）：ML-KEM1024 + P-384 ECDH 混合。
            "secp384r1mlkem1024" => 0x11ed,
            // 官方：`unsupported curve name: <原文>`（保留大小写/空格，Warning 级）。
            _ => {
                crate::log_line(
                    crate::LogLevel::Warning,
                    &format!("transport/internet/tls: unsupported curve name: {raw}"),
                );
                continue;
            }
        };
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

impl TlsClientPolicy {
    /// 官方 `TLSConfig.Build`：allowInsecure 直接拒绝，pcs/vcn 按逗号拆分并 trim；
    /// 两者都没配时走官方默认路径 —— `InsecureSkipVerify=false` + 系统根验链（这里装
    /// `system_roots`，调用方据此装 verifier）。
    /// 返回的错误串已带包前缀（`common/errors:` / `infra/conf:` / `encoding/hex:`）。
    pub fn from_settings(
        ts: &crate::config::TlsSettings,
        server_name: Option<&str>,
    ) -> Result<Self, String> {
        if ts.allow_insecure == Some(true) {
            return Err(REMOVED_ALLOW_INSECURE.to_string());
        }
        let mut pcs = Vec::new();
        if let Some(raw) = ts.pinned_peer_cert_sha256.as_deref() {
            for v in raw.split(',') {
                let t = v.trim();
                if t.is_empty() {
                    continue;
                }
                // 官方允许 OpenSSL 的冒号分隔写法。
                let decoded = decode_hex_go(&t.replace(':', ""))?;
                if decoded.len() != 32 {
                    return Err(format!(
                        "infra/conf: incorrect pinnedPeerCertSha256 length: {t}"
                    ));
                }
                pcs.push(<[u8; 32]>::try_from(decoded.as_slice()).unwrap());
            }
        }
        let mut vcn = Vec::new();
        if let Some(raw) = ts.verify_peer_cert_by_name.as_deref() {
            for v in raw.split(',') {
                let t = v.trim();
                if t.is_empty() {
                    continue;
                }
                vcn.push(t.to_string());
            }
        }
        let server_name = server_name
            .map(|s| s.to_string())
            .or_else(|| ts.server_name.clone())
            .unwrap_or_default();
        // 官方 `config.go` 的 `RootCAs` 始终装系统根：pcs/vcn 都为空时走标准校验，
        // vcn 没有 pin 时也拿它当 CAs 验链。
        let system_roots = Some(system_roots());
        let curve_groups = resolve_curve_names(&ts.curve_preferences)?;
        let fingerprint = ts
            .fingerprint
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        Ok(Self {
            pcs,
            vcn,
            server_name,
            fingerprint,
            system_roots,
            curve_groups,
        })
    }

    /// 是否有显式的校验规则（pin 或 verifyPeerCertByName）；系统根是官方默认装的，不算。
    pub fn has_explicit_rules(&self) -> bool {
        !self.pcs.is_empty() || !self.vcn.is_empty()
    }

    /// 没有任何校验手段（pcs / vcn / 系统根都没有）。调用方据此决定是否装 verifier。
    pub fn is_empty(&self) -> bool {
        self.pcs.is_empty() && self.vcn.is_empty() && self.system_roots.is_none()
    }

    /// 官方 `GetTLSConfig()` 的系统根路径：pcs/vcn 都缺失时用系统根验链 + SNI。
    pub fn with_system_roots(server_name: &str) -> Self {
        Self {
            pcs: Vec::new(),
            vcn: Vec::new(),
            server_name: server_name.to_string(),
            fingerprint: None,
            system_roots: Some(system_roots()),
            curve_groups: Vec::new(),
        }
    }

    /// 测试用：指定根证书池，不碰系统文件。
    pub fn with_system_roots_from(server_name: &str, roots: RootCertStore) -> Self {
        Self {
            pcs: Vec::new(),
            vcn: Vec::new(),
            server_name: server_name.to_string(),
            fingerprint: None,
            system_roots: Some(roots),
            curve_groups: Vec::new(),
        }
    }

    pub fn verifier(&self, provider: Arc<CryptoProvider>) -> Arc<dyn ServerCertVerifier> {
        Arc::new(PeerVerifier {
            provider,
            pcs: self.pcs.clone(),
            vcn: self.vcn.clone(),
            server_name: self.server_name.clone(),
            system_roots: self.system_roots.clone(),
        })
    }
}

/// 官方 Go 在 Linux 上读 `SSL_CERT_FILE`，否则用发行版默认 CA bundle。
/// 解析失败只返回空池（后续校验会报 `peer cert is invalid (against root CAs)`）。
pub fn system_roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let candidates: Vec<String> = match std::env::var("SSL_CERT_FILE") {
        Ok(f) if !f.is_empty() => vec![f],
        _ => vec![
            "/etc/ssl/certs/ca-certificates.crt".to_string(),
            "/etc/pki/tls/certs/ca-bundle.crt".to_string(),
            "/etc/ssl/cert.pem".to_string(),
        ],
    };
    for path in candidates {
        let Ok(data) = std::fs::read(&path) else {
            continue;
        };
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut std::io::Cursor::new(data))
                .flatten()
                .collect();
        if !certs.is_empty() {
            let _ = store.add_parsable_certificates(certs);
            break;
        }
    }
    store
}

fn sha256_der(der: &CertificateDer<'_>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(der.as_ref());
    h.finalize().into()
}

struct PeerVerifier {
    provider: Arc<CryptoProvider>,
    pcs: Vec<[u8; 32]>,
    vcn: Vec<String>,
    server_name: String,
    system_roots: Option<RootCertStore>,
}

impl std::fmt::Debug for PeerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerVerifier")
            .field("pcs", &self.pcs.len())
            .field("vcn", &self.vcn)
            .field("system_roots", &self.system_roots.is_some())
            .finish()
    }
}

impl PeerVerifier {
    fn webpki(&self, roots: RootCertStore) -> Option<Arc<dyn ServerCertVerifier>> {
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            self.provider.clone(),
        )
        .build()
        .ok()
        .map(|v| v as Arc<dyn ServerCertVerifier>)
    }
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let mut pinned_ca: Option<RootCertStore> = None;
        if !self.pcs.is_empty() {
            if self.pcs.contains(&sha256_der(end_entity)) {
                // 官方 foundLeaf：直接放行，后续 vcn 也不再生效。
                return Ok(ServerCertVerified::assertion());
            }
            for c in intermediates {
                if self.pcs.contains(&sha256_der(c)) {
                    let mut roots = RootCertStore::empty();
                    if roots.add(c.clone()).is_ok() {
                        pinned_ca = Some(roots);
                    }
                    break;
                }
            }
            if pinned_ca.is_none() {
                return Err(TlsError::General(
                    "peer cert is unrecognized (against pinnedPeerCertSha256)".to_string(),
                ));
            }
        }

        if !self.vcn.is_empty() {
            // 官方 `config.go`：`CAs := r.RootCAs`（系统根），只有 pcs 命中链上证书时才换成 pinned 池。
            let roots = pinned_ca
                .clone()
                .or_else(|| self.system_roots.clone())
                .unwrap_or_else(RootCertStore::empty);
            if let Some(v) = self.webpki(roots) {
                for name in &self.vcn {
                    let Ok(dns) = ServerName::try_from(name.as_str()) else {
                        continue;
                    };
                    if v.verify_server_cert(end_entity, intermediates, &dns, ocsp_response, now)
                        .is_ok()
                    {
                        return Ok(ServerCertVerified::assertion());
                    }
                }
            }
            return Err(TlsError::General(if pinned_ca.is_some() {
                "peer cert is invalid (against pinned CA and verifyPeerCertByName)".to_string()
            } else {
                "peer cert is invalid (against root CAs and verifyPeerCertByName)".to_string()
            }));
        }

        if let Some(roots) = pinned_ca {
            if self.server_name.is_empty() {
                return Err(TlsError::General(
                    "Pinning CA needs a valid ServerName".to_string(),
                ));
            }
            let name = if let Ok(n) = ServerName::try_from(self.server_name.as_str()) {
                n
            } else {
                server_name.to_owned()
            };
            if let Some(v) = self.webpki(roots) {
                if v.verify_server_cert(end_entity, intermediates, &name, ocsp_response, now)
                    .is_ok()
                {
                    return Ok(ServerCertVerified::assertion());
                }
            }
            return Err(TlsError::General(
                "peer cert is invalid (against pinned CA and serverName)".to_string(),
            ));
        }

        if let Some(roots) = self.system_roots.clone() {
            // 官方在 pcs/vcn 都为空时走系统根 + SNI 校验。
            let name = if self.server_name.is_empty() {
                server_name.to_owned()
            } else if let Ok(n) = ServerName::try_from(self.server_name.as_str()) {
                n
            } else {
                server_name.to_owned()
            };
            if let Some(v) = self.webpki(roots) {
                if v.verify_server_cert(end_entity, intermediates, &name, ocsp_response, now)
                    .is_ok()
                {
                    return Ok(ServerCertVerified::assertion());
                }
            }
            // 系统根校验失败：官方 Go 是「hostname 先于链」——名字对不上时报
            // `tls: failed to verify certificate: x509: certificate is valid for <SANs>, not <name>`；
            // 名字能对上才是 unknown authority（批次 460 取证）。
            let name_text = match ServerName::try_from(self.server_name.as_str()) {
                Ok(n) => match n {
                    ServerName::DnsName(d) => d.as_ref().to_string(),
                    ServerName::IpAddress(ip) => {
                        let std_ip = std::net::IpAddr::from(ip);
                        std_ip.to_string()
                    }
                    _ => self.server_name.clone(),
                },
                Err(_) => self.server_name.clone(),
            };
            let detail = go_verify_text(end_entity.as_ref(), &name_text);
            return Err(TlsError::General(format!(
                "tls: failed to verify certificate: {detail}"
            )));
        }

        // 走到这里说明 pcs/vcn/系统根都没有，调用方不该装这个 verifier。
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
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
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TlsSettings;

    fn ts(json: &str) -> TlsSettings {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn curve_names_resolve_to_group_ids() {
        // 官方 v26.11.9 ParseCurveName 词表（大小写不敏感）。
        assert_eq!(
            resolve_curve_names(&["curvep256".into(), "x25519".into(), "X25519MLKEM768".into()])
                .unwrap(),
            vec![0x0017, 0x001d, 0x11ec]
        );
        // 去重；大小写不敏感，但**不去空白**（官方 `ParseCurveName` 直接
        // `strings.ToLower(name)` 查表，带空格的名字算未命中，落 warning）。
        assert_eq!(
            resolve_curve_names(&["CURVEP256".into(), "curvep256".into()]).unwrap(),
            vec![0x0017]
        );
        assert!(resolve_curve_names(&[" curvep256 ".into()])
            .unwrap()
            .is_empty());
        assert!(
            resolve_curve_names(&["p-256".into(), "secp256r1".into(), "p-384".into()])
                .unwrap()
                .is_empty()
        );
        // P-384 已实现（ring ECDH_P384）；P-521 已实现（p521 crate）。
        assert_eq!(
            resolve_curve_names(&["curvep384".into()]).unwrap(),
            vec![0x0018]
        );
        assert_eq!(
            resolve_curve_names(&["curvep521".into()]).unwrap(),
            vec![0x0019]
        );
        // SecP256r1MLKEM768（0x11eb）与 SecP384r1MLKEM1024（0x11ed）均已实现。
        assert_eq!(
            resolve_curve_names(&["secp256r1mlkem768".into()]).unwrap(),
            vec![0x11eb]
        );
        assert_eq!(
            resolve_curve_names(&["secp384r1mlkem1024".into()]).unwrap(),
            vec![0x11ed]
        );
        // 未知名字按官方语义跳过（落 `unsupported curve name: <原文>` Warning），
        // 不进配置、也不让 `-test` 失败。
        assert!(resolve_curve_names(&["curvep999".into(), "bogus".into()])
            .unwrap()
            .is_empty());
        // 好坏混着写时只保留认得的那些。
        assert_eq!(
            resolve_curve_names(&["bogus".into(), "x25519".into()]).unwrap(),
            vec![0x001d]
        );
        // 空列表 = 默认组合。
        assert!(resolve_curve_names(&[]).unwrap().is_empty());
    }

    #[test]
    fn curve_preferences_flow_into_policy() {
        let p = TlsClientPolicy::from_settings(
            &ts(r#"{"curvePreferences":["curvep256","x25519"]}"#),
            None,
        )
        .unwrap();
        assert_eq!(p.curve_groups, vec![0x0017, 0x001d]);
        let p = TlsClientPolicy::from_settings(&ts(r#"{}"#), None).unwrap();
        assert!(p.curve_groups.is_empty());
    }

    #[test]
    fn allow_insecure_is_rejected_with_official_message() {
        let err =
            TlsClientPolicy::from_settings(&ts(r#"{"allowInsecure":true}"#), None).unwrap_err();
        assert_eq!(err, REMOVED_ALLOW_INSECURE);
        // 显式 false 不报错（官方只拒 true）。
        assert!(TlsClientPolicy::from_settings(&ts(r#"{"allowInsecure":false}"#), None).is_ok());
    }

    #[test]
    fn pcs_hex_errors_match_go() {
        assert_eq!(
            decode_hex_go("zzzz").unwrap_err(),
            "encoding/hex: invalid byte: U+007A 'z'"
        );
        assert_eq!(
            decode_hex_go("abc").unwrap_err(),
            "encoding/hex: odd length hex string"
        );
        let err = TlsClientPolicy::from_settings(&ts(r#"{"pinnedPeerCertSha256":"abcd"}"#), None)
            .unwrap_err();
        assert_eq!(
            err,
            "infra/conf: incorrect pinnedPeerCertSha256 length: abcd"
        );
    }

    #[test]
    fn pcs_accepts_colons_and_lists() {
        let hex16: Vec<String> = (0u8..16).map(|i| format!("{i:02x}")).collect();
        let a = format!("{}:{}", hex16.join(":"), hex16.join(":"));
        let b = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
        let p = TlsClientPolicy::from_settings(
            &ts(&format!(r#"{{"pinnedPeerCertSha256":"{a}, {b}"}}"#)),
            None,
        )
        .unwrap();
        assert_eq!(p.pcs.len(), 2);
        assert_eq!(p.pcs[0][0], 0x00);
        assert_eq!(p.pcs[1][0], 0xff);
    }

    #[test]
    fn vcn_splits_and_trims() {
        let p = TlsClientPolicy::from_settings(
            &ts(r#"{"verifyPeerCertByName":"example.com, foo.com ,,"}"#),
            Some("hysteria"),
        )
        .unwrap();
        assert_eq!(
            p.vcn,
            vec!["example.com".to_string(), "foo.com".to_string()]
        );
        assert!(p.pcs.is_empty());
        assert!(!p.is_empty());
        assert_eq!(p.server_name, "hysteria");
    }

    /// 系统根验链：同一条 CA 签出的叶证书应放行；换成无关 CA 必须拒绝。
    /// 用 rcgen 现造 CA + 叶证书，根池直接构造，不读系统文件。
    #[test]
    fn vcn_without_pin_uses_system_roots() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa};

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_p = CertificateParams::new(vec![]).unwrap();
        ca_p.distinguished_name
            .push(DnType::CommonName, "rxray-vcn-ca");
        ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_p.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let mut pol = TlsClientPolicy::with_system_roots_from("localhost", roots);
        pol.vcn = vec!["localhost".to_string()];
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let name = ServerName::try_from("localhost").unwrap();
        let leaf_der = leaf.der().clone();
        let certs = [leaf_der.clone()];
        pol.verifier(provider.clone())
            .verify_server_cert(&leaf_der, &[], &name, &[], UnixTime::now())
            .expect("vcn 无 pin 时应按系统根验链");

        // 无关 CA：即便 vcn 名字对，也必须报「against root CAs and verifyPeerCertByName」。
        let mut other_roots = RootCertStore::empty();
        let other_key = rcgen::KeyPair::generate().unwrap();
        other_roots
            .add(
                CertificateParams::new(vec![])
                    .unwrap()
                    .self_signed(&other_key)
                    .unwrap()
                    .der()
                    .clone(),
            )
            .unwrap();
        let pol = TlsClientPolicy::with_system_roots_from("localhost", other_roots);
        let mut pol = pol;
        pol.vcn = vec!["localhost".to_string()];
        let err = pol
            .verifier(provider)
            .verify_server_cert(&certs[0], &[], &name, &[], UnixTime::now())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("against root CAs and verifyPeerCertByName"),
            "{err}"
        );
    }

    #[test]
    fn default_settings_get_system_roots() {
        let p =
            TlsClientPolicy::from_settings(&ts(r#"{"serverName":"example.com"}"#), None).unwrap();
        assert!(!p.is_empty(), "未配 pcs/vcn 时必须装系统根校验，而不是放行");
        assert!(p.system_roots.is_some());
        assert_eq!(p.server_name, "example.com");

        // 配了 pcs 就走 pin 路径，不再叠加系统根（官方同：InsecureSkipVerify=true + 自定义校验）。
        let p = TlsClientPolicy::from_settings(
            &ts(r#"{"pinnedPeerCertSha256":"0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"}"#),
            Some("localhost"),
        )
        .unwrap();
        assert!(
            p.system_roots.is_some(),
            "官方 RootCAs 始终装系统根，pcs 只是额外覆盖"
        );
        assert!(!p.is_empty());
    }

    #[test]
    fn system_roots_verify_chain_and_reject_unknown_ca() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
        fn make_ca(cn: &str) -> (KeyPair, rcgen::Certificate) {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![]).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = p.self_signed(&key).unwrap();
            (key, cert)
        }
        fn make_leaf(ca_key: &KeyPair, ca: &rcgen::Certificate, name: &str) -> rcgen::Certificate {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
            p.distinguished_name.push(DnType::CommonName, name);
            p.signed_by(&key, ca, ca_key).unwrap()
        }

        // 这里用 `_unchecked` 版本的 sig 参数说明见 rcgen 0.13：`signed_by(&key, issuer, issuer_key)`
        let (ca_key, ca) = make_ca("rxray-test-ca");
        let leaf = make_leaf(&ca_key, &ca, "localhost");
        let (other_key, other) = make_ca("rxray-other-ca");
        let other_leaf = make_leaf(&other_key, &other, "localhost");

        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let pol = TlsClientPolicy::with_system_roots_from("localhost", roots);
        let provider = rustls::crypto::ring::default_provider().into();
        let v = pol.verifier(provider);
        let dns = ServerName::try_from("localhost").unwrap();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_700_000_000));
        assert!(
            v.verify_server_cert(leaf.der(), &[], &dns, &[], now)
                .is_ok(),
            "system roots should trust the CA-signed leaf"
        );
        let err = v
            .verify_server_cert(other_leaf.der(), &[], &dns, &[], now)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("x509: certificate signed by unknown authority"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn system_roots_are_not_explicit_rules() {
        let p = TlsClientPolicy::with_system_roots("localhost");
        assert!(!p.is_empty(), "系统根仍然是一个 verifier");
        assert!(
            !p.has_explicit_rules(),
            "系统根不算显式规则，allowSelfSigned 应能跳过它"
        );
    }

    #[test]
    fn go_rfc3339_utc_formats_known_timestamps() {
        // local=false 走 UTC（unix gmtime / windows 统一 Z），结果确定。
        assert_eq!(go_rfc3339(0, false), "1970-01-01T00:00:00Z");
        assert_eq!(go_rfc3339(1_700_000_000, false), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn go_verify_text_invalid_der_falls_back_to_unknown_authority() {
        assert_eq!(
            go_verify_text(&[0xDE, 0xAD, 0xBE, 0xEF], "example.com"),
            "x509: certificate signed by unknown authority"
        );
    }

    #[test]
    fn go_verify_text_dns_san_mismatch_lists_dns_names() {
        use rcgen::{CertificateParams, KeyPair};
        let key = KeyPair::generate().unwrap();
        let p = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        let cert = p.self_signed(&key).unwrap();
        let text = go_verify_text(cert.der(), "other.com");
        assert_eq!(
            text,
            "x509: certificate is valid for example.com, not other.com"
        );
    }

    #[test]
    fn go_verify_text_ip_san_mismatch_lists_ip_names() {
        use rcgen::{CertificateParams, KeyPair, SanType};
        use std::net::{IpAddr, Ipv4Addr};
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        let cert = p.self_signed(&key).unwrap();
        let text = go_verify_text(cert.der(), "8.8.8.8");
        assert_eq!(
            text,
            "x509: certificate is valid for 127.0.0.1, not 8.8.8.8"
        );
    }
}
