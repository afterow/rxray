//! 官方 `xray tls` 子命令：`hash` 与 `cert`。
//!
//! 口径取自 `/home/user/ref/xray-core-26.11.9/main/commands/all/tls/{hash,cert}.go`
//! 与 `common/protocol/tls/cert/cert.go`：
//! - `hash`：SHA-256(证书 DER)，首张标 `Leaf SHA256:`，其余标 `CA <CN> SHA256:`，
//!   列宽按官方 tabwriter（padding=2）对齐；
//! - `cert`：ECDSA P-256 自签（Go `x509.CreateCertificate` 的字段顺序与编码），
//!   NotBefore=now-1h、NotAfter=now+expire、KeyUsage/ExtKeyUsage/BasicConstraints/SAN
//!   逐项照抄；私钥 PEM 标签官方硬编码为 `RSA PRIVATE KEY`（内容仍是 PKCS#8）。
//!
//! `ping`（uTLS 指纹拨号）与 `ech`（HPKE/ECH 配置）尚未实现。

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::Engine as _;
use sha2::Digest as _;
use sha1::Digest as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- DER 编码

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n < 0x100 {
        vec![0x81, n as u8]
    } else if n < 0x1_0000 {
        vec![0x82, (n >> 8) as u8, n as u8]
    } else {
        vec![0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn cat(items: &[Vec<u8>]) -> Vec<u8> {
    items.iter().flat_map(|i| i.iter().copied()).collect()
}

fn seq(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &cat(items))
}

fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

fn octet(body: &[u8]) -> Vec<u8> {
    tlv(0x04, body)
}

fn boolean(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn bit_string(bits: &[u8], unused: u8) -> Vec<u8> {
    let mut body = vec![unused];
    body.extend_from_slice(bits);
    tlv(0x03, &body)
}

fn integer_positive(bytes: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let v = &bytes[start..];
    if v[0] & 0x80 != 0 {
        let mut body = vec![0u8];
        body.extend_from_slice(v);
        tlv(0x02, &body)
    } else {
        tlv(0x02, v)
    }
}

/// Go 的 `pkix` 对可打印字符用 PrintableString，其余用 UTF8String。
fn dir_string(s: &str) -> Vec<u8> {
    let printable = !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
                )
        });
    if printable {
        tlv(0x13, s.as_bytes())
    } else {
        tlv(0x0c, s.as_bytes())
    }
}

/// X.509 `Name`：RDNSequence，官方顺序是 Organization 在前、CommonName 在后。
fn name(org: &str, common_name: &str) -> Vec<u8> {
    const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    let mut rdns = Vec::new();
    if !org.is_empty() {
        rdns.push(tlv(0x31, &seq(&[oid(OID_O), dir_string(org)])));
    }
    if !common_name.is_empty() {
        rdns.push(tlv(0x31, &seq(&[oid(OID_CN), dir_string(common_name)])));
    }
    seq(&rdns)
}

fn utc_time(t: SystemTime) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = utc_parts(t);
    let text = if y < 2050 {
        format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, mo, d, h, mi, s)
    } else {
        // 官方 x509 对 >=2050 用 GeneralizedTime；本命令默认 90 天，防御性支持。
        return tlv(
            0x18,
            format!("{:04}{:02}{:02}{:02}{:02}{:02}Z", y, mo, d, h, mi, s).as_bytes(),
        );
    };
    tlv(0x17, text.as_bytes())
}

fn utc_parts(t: SystemTime) -> (i64, u8, u8, u8, u8, u8) {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        #[cfg(unix)]
        {
            libc::gmtime_r(&secs, &mut tm);
        }
        #[cfg(windows)]
        {
            libc::gmtime_s(&mut tm, &secs);
        }
        (
            tm.tm_year as i64 + 1900,
            (tm.tm_mon + 1) as u8,
            tm.tm_mday as u8,
            tm.tm_hour as u8,
            tm.tm_min as u8,
            tm.tm_sec as u8,
        )
    }
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; n];
    SystemRandom::new().fill(&mut out).map_err(|_| "failed to read random bytes".to_string())?;
    Ok(out)
}

// ---------------------------------------------------------------- tls cert

/// `xray tls cert` 的参数（默认值与官方 flag 定义一致）。
pub struct CertOpts {
    pub domains: Vec<String>,
    pub name: String,
    pub org: String,
    pub is_ca: bool,
    pub json: bool,
    pub file: String,
    pub expire_secs: u64,
}

impl Default for CertOpts {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            name: "Xray Inc".to_string(),
            org: "Xray Inc".to_string(),
            is_ca: false,
            json: true,
            file: String::new(),
            expire_secs: 90 * 24 * 3600,
        }
    }
}

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn extension(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid(oid_bytes)];
    if critical {
        parts.push(boolean(true));
    }
    parts.push(octet(value));
    seq(&parts)
}

fn key_usage_bits(is_ca: bool) -> (Vec<u8>, u8) {
    if is_ca {
        // digitalSignature(0) + keyEncipherment(2) + keyCertSign(5)
        (vec![0xa4], 2)
    } else {
        // digitalSignature(0) + keyEncipherment(2)
        (vec![0xa0], 5)
    }
}

fn san_value(domains: &[String]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = domains
        .iter()
        .map(|d| tlv(0x82, d.as_bytes()))
        .collect();
    seq(&items)
}

fn pem_wrap(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// 生成证书：返回 `(证书 PEM, 私钥 PEM)`。
fn generate_cert(opts: &CertOpts) -> Result<(String, String), String> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "failed to generate self private key".to_string())?;
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| "failed to load generated private key".to_string())?;
    let public = key_pair.public_key().as_ref().to_vec();

    let now = SystemTime::now();
    let not_before = now - Duration::from_secs(3600);
    let not_after = now + Duration::from_secs(opts.expire_secs);

    // 128 位随机序列号（Go: rand.Int(2^128)）。
    let serial_bytes = random_bytes(16)?;

    let mut extensions = Vec::new();
    let (bits, unused) = key_usage_bits(opts.is_ca);
    extensions.push(extension(OID_KEY_USAGE, true, &bit_string(&bits, unused)));
    extensions.push(extension(
        OID_EXT_KEY_USAGE,
        false,
        &seq(&[oid(OID_SERVER_AUTH)]),
    ));
    let bc_value = if opts.is_ca {
        seq(&[boolean(true)])
    } else {
        seq(&[])
    };
    extensions.push(extension(OID_BASIC_CONSTRAINTS, true, &bc_value));
    if opts.is_ca {
        // Go 仅在 IsCA 时按 RFC 5280 方法 1 生成 SKI：SHA-1(BIT STRING 里的公钥点)。
        let mut hasher = sha1::Sha1::new();
        hasher.update(&public);
        let digest = hasher.finalize();
        extensions.push(extension(OID_SUBJECT_KEY_ID, false, &octet(&digest)));
    }
    if !opts.domains.is_empty() {
        extensions.push(extension(OID_SAN, false, &san_value(&opts.domains)));
    }

    let subject = name(&opts.org, &opts.name);
    let spki = seq(&[
        seq(&[oid(OID_EC_PUBLIC_KEY), oid(OID_P256)]),
        bit_string(&public, 0),
    ]);
    let version = tlv(0xa0, &integer_positive(&[0x02]));

    let tbs = seq(&[
        version,
        integer_positive(&serial_bytes),
        seq(&[oid(OID_ECDSA_SHA256)]),
        subject.clone(),
        seq(&[utc_time(not_before), utc_time(not_after)]),
        subject,
        spki,
        tlv(0xa3, &seq(&extensions)),
    ]);

    let sig = key_pair
        .sign(&rng, &tbs)
        .map_err(|_| "failed to sign certificate".to_string())?;
    let der = seq(&[
        tbs,
        seq(&[oid(OID_ECDSA_SHA256)]),
        bit_string(sig.as_ref(), 0),
    ]);

    // 官方 ToPEM 把私钥标签硬编码成 RSA PRIVATE KEY。
    Ok((pem_wrap("CERTIFICATE", &der), pem_wrap("RSA PRIVATE KEY", pkcs8.as_ref())))
}

fn go_json_array(lines: &[&str]) -> String {
    let mut out = String::new();
    for (i, l) in lines.iter().enumerate() {
        out.push_str("    \"");
        out.push_str(l);
        out.push('"');
        if i + 1 < lines.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out
}

/// 执行 `xray tls cert`：默认把证书/私钥以 JSON 打到 stdout，`-file` 另存 `.crt`/`.key`。
pub fn cmd_tls_cert(opts: &CertOpts) -> Result<(), String> {
    let (cert_pem, key_pem) = generate_cert(opts)?;
    if opts.json {
        let cert_lines: Vec<&str> = cert_pem.trim_end().split('\n').collect();
        let key_lines: Vec<&str> = key_pem.trim_end().split('\n').collect();
        let mut out = String::from("{\n  \"certificate\": [\n");
        out.push_str(&go_json_array(&cert_lines));
        out.push_str("  ],\n  \"key\": [\n");
        out.push_str(&go_json_array(&key_lines));
        out.push_str("  ]\n}");
        println!("{out}");
    }
    if !opts.file.is_empty() {
        std::fs::write(format!("{}.crt", opts.file), cert_pem.as_bytes())
            .map_err(|e| format!("failed to save file: {e}"))?;
        std::fs::write(format!("{}.key", opts.file), key_pem.as_bytes())
            .map_err(|e| format!("failed to save file: {e}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------- tls hash

/// 复刻 Go 的 `os.Open` 错误文案（`open <path>: no such file or directory` 等）。
fn go_open_error(path: &str, e: &std::io::Error) -> String {
    let reason = match e.raw_os_error() {
        Some(2) => "no such file or directory".to_string(),
        Some(13) => "permission denied".to_string(),
        Some(21) => "is a directory".to_string(),
        _ => e.to_string().to_lowercase(),
    };
    format!("open {path}: {reason}")
}

/// 解析 PEM 或 DER 里的证书链，返回 `(DER, CN)` 列表。
fn parse_certificates(content: &[u8]) -> Result<Vec<(Vec<u8>, String)>, String> {
    let mut out = Vec::new();
    if content.windows(5).any(|w| w == b"BEGIN") {
        let mut rest: &[u8] = content;
        loop {
            let (next, pem) = match x509_parser::pem::parse_x509_pem(rest) {
                Ok(v) => v,
                Err(_) => break,
            };
            match pem.parse_x509() {
                Ok(cert) => out.push((pem.contents.clone(), common_name_of(&cert))),
                Err(e) => return Err(format!("Unable to decode certificate: {e:?}")),
            }
            rest = next;
        }
        return Ok(out);
    }
    // DER：可能是单张，也可能是多张串联（Go 的 x509.ParseCertificates）。
    let mut rest: &[u8] = content;
    while !rest.is_empty() {
        match x509_parser::parse_x509_certificate(rest) {
            Ok((next, cert)) => {
                out.push((cert.as_ref().to_vec(), common_name_of(&cert)));
                if next.is_empty() {
                    break;
                }
                rest = next;
            }
            Err(e) => return Err(format!("Unable to parse certificates: {e}")),
        }
    }
    Ok(out)
}

fn common_name_of(cert: &x509_parser::certificate::X509Certificate<'_>) -> String {
    cert.subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("")
        .to_string()
}

/// 执行 `xray tls hash --cert <file>`：官方把结果按 tabwriter（padding=2）对齐打印。
pub fn cmd_tls_hash(path: &str) -> String {
    let content = match std::fs::read(path) {
        Ok(c) => c,
        Err(e) => return go_open_error(path, &e),
    };
    let certs = match parse_certificates(&content) {
        Ok(c) => c,
        Err(e) => return e,
    };
    if certs.is_empty() {
        return "No certificates found".to_string();
    }
    let rows: Vec<(String, String)> = certs
        .iter()
        .enumerate()
        .map(|(i, (der, cn))| {
            let label = if i == 0 {
                "Leaf SHA256:".to_string()
            } else {
                format!("CA <{cn}> SHA256:")
            };
            let digest = hex::encode(sha2::Sha256::digest(der));
            (label, digest)
        })
        .collect();
    let width = rows.iter().map(|(l, _)| l.len()).max().unwrap_or(0) + 2;
    let mut out = String::new();
    for (label, digest) in rows {
        out.push_str(&format!("{label:<width$}{digest}\n"));
    }
    out
}

// ---------------------------------------------------------------- CLI 入口

fn parse_duration(text: &str) -> Result<u64, String> {
    // Go flag.Duration 的最小实现：`30s` / `1h30m` / `240h` / `1.5h`，裸数字按 ns。
    if text.is_empty() {
        return Err(format!("time: invalid duration {text:?}"));
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut total_ns: f64 = 0.0;
    let mut any = false;
    if bytes[i] == b'-' || bytes[i] == b'+' {
        if bytes[i] == b'-' {
            return Err(format!("time: invalid duration {text:?}"));
        }
        i += 1;
    }
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if start == i {
            return Err(format!("time: invalid duration {text:?}"));
        }
        let num: f64 = text[start..i]
            .parse()
            .map_err(|_| format!("time: invalid duration {text:?}"))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &text[unit_start..i];
        let scale: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            "" if i == bytes.len() && unit_start == i => {
                // 官方也接受纯数字（按 ns）。
                if start == 0 && i == bytes.len() {
                    total_ns += num;
                    any = true;
                    break;
                }
                return Err(format!("time: invalid duration {text:?}"));
            }
            _ => return Err(format!("unknown unit {unit:?} in duration {text:?}")),
        };
        total_ns += num * scale;
        any = true;
    }
    if !any {
        return Err(format!("time: invalid duration {text:?}"));
    }
    Ok((total_ns / 1e9) as u64)
}

fn flag_value(argv: &[String], i: &mut usize, inline: Option<String>, flag: &str) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    *i += 1;
    argv.get(*i).cloned().ok_or_else(|| format!("flag needs an argument: {flag}"))
}

fn parse_bool(text: &str) -> Result<bool, String> {
    match text {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!("invalid boolean value {text:?}")),
    }
}

/// 执行 `xray tls <subcommand>`。
pub fn run_cli(argv: &[String]) -> Result<(), String> {
    let Some(sub) = argv.first() else {
        print!("{}", crate::cmdhelp::help_for(&["tls".to_string()]).unwrap_or_default());
        return Ok(());
    };
    match sub.as_str() {
        "hash" => {
            let mut path = "fullchain.pem".to_string();
            let mut i = 1usize;
            while i < argv.len() {
                let a = argv[i].as_str();
                let (flag, inline) = match a.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (a, None),
                };
                match flag {
                    "-cert" | "--cert" => path = flag_value(argv, &mut i, inline, flag)?,
                    other => return Err(format!("flag provided but not defined: {other}")),
                }
                i += 1;
            }
            print!("{}", cmd_tls_hash(&path));
            Ok(())
        }
        "cert" => {
            let mut opts = CertOpts::default();
            let mut i = 1usize;
            while i < argv.len() {
                let a = argv[i].as_str();
                let (flag, inline) = match a.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (a, None),
                };
                match flag {
                    "-domain" | "--domain" => {
                        let v = flag_value(argv, &mut i, inline, flag)?;
                        if v.is_empty() {
                            return Err("empty value".to_string());
                        }
                        opts.domains.push(v);
                    }
                    "-name" | "--name" => opts.name = flag_value(argv, &mut i, inline, flag)?,
                    "-org" | "--org" => opts.org = flag_value(argv, &mut i, inline, flag)?,
                    "-file" | "--file" => opts.file = flag_value(argv, &mut i, inline, flag)?,
                    "-expire" | "--expire" => {
                        let v = flag_value(argv, &mut i, inline, flag)?;
                        opts.expire_secs = parse_duration(&v)?;
                    }
                    "-ca" | "--ca" => {
                        opts.is_ca = match inline {
                            Some(v) => parse_bool(&v)?,
                            None => true,
                        };
                    }
                    "-json" | "--json" => {
                        opts.json = match inline {
                            Some(v) => parse_bool(&v)?,
                            None => true,
                        };
                    }
                    other => return Err(format!("flag provided but not defined: {other}")),
                }
                i += 1;
            }
            cmd_tls_cert(&opts)
        }
        "ping" | "ech" => Err(format!(
            "rxray: tls {sub} is not implemented yet (official 26.11.9 ships it)"
        )),
        other => Err(format!(
            "unknown tls subcommand: {other}\n{}",
            crate::cmdhelp::help_for(&["tls".to_string()]).unwrap_or_default()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem_to_der(pem: &str) -> Vec<u8> {
        let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        parsed.contents.clone()
    }

    #[test]
    fn cert_matches_official_field_shape() {
        let opts = CertOpts {
            domains: vec!["example.com".to_string()],
            ..Default::default()
        };
        let (cert_pem, key_pem) = generate_cert(&opts).unwrap();
        // 官方 ToPEM 的私钥标签硬编码为 RSA PRIVATE KEY。
        assert!(key_pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
        assert!(cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        let der = pem_to_der(&cert_pem);
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "Xray Inc"
        );
        assert_eq!(
            cert.subject()
                .iter_organization()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "Xray Inc"
        );
        let ku = cert.key_usage().unwrap().unwrap();
        assert!(ku.value.digital_signature());
        assert!(ku.value.key_encipherment());
        assert!(!ku.value.key_cert_sign());
        let bc = cert.basic_constraints().unwrap().unwrap();
        assert!(!bc.value.ca);
        let san = cert.subject_alternative_name().unwrap().unwrap();
        assert_eq!(san.value.general_names.len(), 1);
        // RFC 5280 要求 KeyUsage/BasicConstraints 为 critical。
        assert!(ku.critical);
        assert!(bc.critical);
        // NotBefore 约 now-1h，NotAfter 约 now+90 天。
        let nb = cert.validity().not_before.timestamp();
        let na = cert.validity().not_after.timestamp();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((nb - (now - 3600)).abs() <= 5);
        assert!((na - (now + 90 * 24 * 3600)).abs() <= 5);
    }

    #[test]
    fn ca_flag_sets_cert_sign_and_ca() {
        let opts = CertOpts {
            is_ca: true,
            ..Default::default()
        };
        let (cert_pem, _) = generate_cert(&opts).unwrap();
        let der = pem_to_der(&cert_pem);
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let ku = cert.key_usage().unwrap().unwrap();
        assert!(ku.value.key_cert_sign());
        assert!(cert.basic_constraints().unwrap().unwrap().value.ca);
    }

    #[test]
    fn hash_reports_leaf_sha256() {
        let opts = CertOpts::default();
        let (cert_pem, _) = generate_cert(&opts).unwrap();
        let path = std::env::temp_dir().join("rxray_tls_hash_test.pem");
        std::fs::write(&path, cert_pem.as_bytes()).unwrap();
        let out = cmd_tls_hash(path.to_str().unwrap());
        let der = pem_to_der(&cert_pem);
        let expect = hex::encode(sha2::Sha256::digest(&der));
        assert_eq!(out, format!("Leaf SHA256:  {expect}\n"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn hash_missing_file_uses_go_error_text() {
        assert_eq!(
            cmd_tls_hash("/tmp/rxray-nope-cert.pem"),
            "open /tmp/rxray-nope-cert.pem: no such file or directory"
        );
    }
}
