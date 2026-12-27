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
//! `ech`（HPKE/ECH 配置）与 `ping`（uTLS Chrome 指纹拨号）均已实现：
//! `ping` 由 `run_cli` 的 `"ping"` 分支解析参数后调用本文件的 `cmd_tls_ping`，
//! 握手走 `crate::transport::tls13::connect_insecure`（insecure 跳过证书链校验），
//! 其 Chrome 指纹 ClientHello 由 `crate::transport::tls13::build_chrome_client_hello`
//! 构造（GREASE 套件/扩展 + X25519MLKEM768 混合份额，对齐官方 utls HelloChrome_Auto）。

use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sha1::Digest as _;
use sha2::Digest as _;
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
                    b' ' | b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b','
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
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
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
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
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| "failed to read random bytes".to_string())?;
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
    let items: Vec<Vec<u8>> = domains.iter().map(|d| tlv(0x82, d.as_bytes())).collect();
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
    Ok((
        pem_wrap("CERTIFICATE", &der),
        pem_wrap("RSA PRIVATE KEY", pkcs8.as_ref()),
    ))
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
        while let Ok((next, pem)) = x509_parser::pem::parse_x509_pem(rest) {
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

fn flag_value(
    argv: &[String],
    i: &mut usize,
    inline: Option<String>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    *i += 1;
    argv.get(*i).cloned().ok_or_else(|| {
        format!(
            "flag needs an argument: {}",
            crate::app::cli::go_flag_name(flag)
        )
    })
}

fn parse_bool(text: &str) -> Result<bool, String> {
    match text {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!("invalid boolean value {text:?}")),
    }
}

/// 执行 `xray tls <subcommand>`。
/// 官方各 tls 子命令的 usage 行（`flag` 报错时逐字打印）。
fn tls_usage_line(sub: &str) -> &'static str {
    match sub {
        "cert" => "xray tls cert [--ca] [--domain=example.com] [--expire=240h]",
        "ping" => "xray tls ping [-ip <ip>] <domain>",
        "hash" => "xray tls hash",
        "ech" => {
            "xray tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]"
        }
        _ => "xray tls",
    }
}

pub async fn run_cli(argv: &[String]) -> Result<(), String> {
    let Some(sub) = argv.first() else {
        // 官方：裸 `xray tls` 把完整 usage 打到 stderr，rc=2。
        return Err(crate::cmdhelp::help_for(&["tls".to_string()])
            .unwrap_or_default()
            .to_string());
    };
    let path = format!("tls {sub}");
    let line = tls_usage_line(sub);
    crate::app::cli::with_usage(run_tls_sub(argv, sub).await, &path, line)
}

async fn run_tls_sub(argv: &[String], sub: &str) -> Result<(), String> {
    match sub {
        "hash" => {
            let mut path = "fullchain.pem".to_string();
            let mut i = 1usize;
            while i < argv.len() {
                let a = argv[i].as_str();
                if a == "--" || a == "-" || !a.starts_with('-') {
                    // Go `flag`：`--` 消费后剩余全当位置参数；子命令不使用位置参数，直接忽略。
                    break;
                }
                let (flag, inline) = match a.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (a, None),
                };
                match flag {
                    "-cert" | "--cert" => path = flag_value(argv, &mut i, inline, flag)?,
                    other if crate::app::cli::is_help_flag(other) => {
                        return Err(crate::app::cli::usage_error(
                            &format!("tls {sub}"),
                            tls_usage_line(sub),
                        ))
                    }
                    other => return Err(crate::app::cli::undefined_flag(other)),
                }
                i += 1;
            }
            // 官方 `fmt.Println`：末尾带换行。
            println!("{}", cmd_tls_hash(&path));
            Ok(())
        }
        "cert" => {
            let mut opts = CertOpts::default();
            let mut i = 1usize;
            while i < argv.len() {
                let a = argv[i].as_str();
                if a == "--" || a == "-" || !a.starts_with('-') {
                    // 同上：位置参数一律忽略（`xray tls cert extra` 照常生成证书）。
                    break;
                }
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
                        // Go `flag` 在解析失败时就报：`invalid value "x" for flag -expire: parse error`
                        opts.expire_secs = parse_duration(&v).map_err(|_| {
                            format!("invalid value {v:?} for flag -expire: parse error")
                        })?;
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
                    other if crate::app::cli::is_help_flag(other) => {
                        return Err(crate::app::cli::usage_error(
                            &format!("tls {sub}"),
                            tls_usage_line(sub),
                        ))
                    }
                    other => return Err(crate::app::cli::undefined_flag(other)),
                }
                i += 1;
            }
            cmd_tls_cert(&opts)
        }
        "ech" => {
            let mut opts = EchOpts::default();
            let mut i = 1usize;
            while i < argv.len() {
                let a = argv[i].as_str();
                let (flag, inline) = match a.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (a, None),
                };
                match flag {
                    "-i" | "-input" | "--input" => {
                        opts.input = flag_value(argv, &mut i, inline, flag)?
                    }
                    "-serverName" | "--serverName" => {
                        opts.server_name = flag_value(argv, &mut i, inline, flag)?
                    }
                    "-pem" | "--pem" => {
                        opts.pem = match inline {
                            Some(v) => parse_bool(&v)?,
                            None => true,
                        }
                    }
                    other if crate::app::cli::is_help_flag(other) => {
                        return Err(crate::app::cli::usage_error(
                            &format!("tls {sub}"),
                            tls_usage_line(sub),
                        ))
                    }
                    other => return Err(crate::app::cli::undefined_flag(other)),
                }
                i += 1;
            }
            cmd_tls_ech(&opts)
        }
        "ping" => {
            let mut opts = PingOpts {
                target: String::new(),
                ip: String::new(),
            };
            let mut i = 1usize;
            while i < argv.len() {
                let a = argv[i].as_str();
                let (flag, inline) = match a.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (a, None),
                };
                match flag {
                    "-ip" | "--ip" => opts.ip = flag_value(argv, &mut i, inline, flag)?,
                    other if crate::app::cli::is_help_flag(other) => {
                        return Err(crate::app::cli::usage_error(
                            &format!("tls {sub}"),
                            tls_usage_line(sub),
                        ))
                    }
                    other if other.starts_with('-') => {
                        return Err(crate::app::cli::undefined_flag(other))
                    }
                    _ => {
                        if opts.target.is_empty() {
                            opts.target = a.to_string();
                        }
                    }
                }
                i += 1;
            }
            if opts.target.is_empty() {
                return Err("domain not specified".to_string());
            }
            cmd_tls_ping(&opts).await
        }
        other => Err(crate::app::cli::unknown_command_err(
            &format!("tls {other}"),
            Some("tls"),
        )),
    }
}

// ---------------------------------------------------------------- tls ech

/// `xray tls ech` 的参数。
pub struct EchOpts {
    pub server_name: String,
    pub pem: bool,
    pub input: String,
}

impl Default for EchOpts {
    fn default() -> Self {
        Self {
            server_name: "cloudflare-ech.com".to_string(),
            pem: false,
            input: String::new(),
        }
    }
}

const ECH_VERSION: u16 = 0xfe0d;
const HPKE_KEM_X25519: u16 = 0x0020;
const HPKE_KDF_SHA256: u16 = 1;
const HPKE_KDF_SHA384: u16 = 2;
const HPKE_KDF_SHA512: u16 = 3;
const HPKE_AEAD_AES128GCM: u16 = 1;
const HPKE_AEAD_AES256GCM: u16 = 2;
const HPKE_AEAD_CHACHA20POLY1305: u16 = 3;

fn be16(v: u16) -> Vec<u8> {
    vec![(v >> 8) as u8, v as u8]
}

/// 官方 `marshalBinary(EchConfig)` 的等价编码（X25519 + 9 组 KDF/AEAD）。
fn ech_config_bytes(public_key: &[u8], server_name: &str) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.push(0u8); // configID
    inner.extend(be16(HPKE_KEM_X25519));
    inner.extend(be16(public_key.len() as u16));
    inner.extend_from_slice(public_key);
    let suites: [(u16, u16); 9] = [
        (HPKE_KDF_SHA256, HPKE_AEAD_AES128GCM),
        (HPKE_KDF_SHA256, HPKE_AEAD_AES256GCM),
        (HPKE_KDF_SHA256, HPKE_AEAD_CHACHA20POLY1305),
        (HPKE_KDF_SHA384, HPKE_AEAD_AES128GCM),
        (HPKE_KDF_SHA384, HPKE_AEAD_AES256GCM),
        (HPKE_KDF_SHA384, HPKE_AEAD_CHACHA20POLY1305),
        (HPKE_KDF_SHA512, HPKE_AEAD_AES128GCM),
        (HPKE_KDF_SHA512, HPKE_AEAD_AES256GCM),
        (HPKE_KDF_SHA512, HPKE_AEAD_CHACHA20POLY1305),
    ];
    inner.extend(be16((suites.len() * 4) as u16));
    for (kdf, aead) in suites {
        inner.extend(be16(kdf));
        inner.extend(be16(aead));
    }
    inner.push(0u8); // maxNameLength
    inner.push(server_name.len() as u8);
    inner.extend_from_slice(server_name.as_bytes());
    inner.extend(be16(0)); // extensions 长度

    let mut out = be16(ECH_VERSION);
    out.extend(be16(inner.len() as u16));
    out.extend(inner);
    out
}

fn x25519_public_key(private: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*private);
    x25519_dalek::PublicKey::from(&secret).to_bytes()
}

/// 解析 `ECHServerKeys`（可多段）：`u16 len(priv) priv u16 len(config) config`。
fn parse_ech_key_sets(data: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if data.len() - pos < 2 {
            return Err("invalid length".to_string());
        }
        let key_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if data.len() - pos < key_len + 4 {
            return Err("invalid length".to_string());
        }
        let config_len =
            u16::from_be_bytes([data[pos + key_len + 2], data[pos + key_len + 3]]) as usize;
        if data.len() - pos < 2 + key_len + 2 + config_len {
            return Err("invalid length".to_string());
        }
        let priv_key = data[pos + 2..pos + 2 + key_len].to_vec();
        let config = data[pos + 2 + key_len + 2..pos + 2 + key_len + 2 + config_len].to_vec();
        out.push((priv_key, config));
        pos += 2 + key_len + 2 + config_len;
    }
    Ok(out)
}

fn ech_output(config_buffer: &[u8], key_buffer: &[u8], pem: bool) {
    if pem {
        print!("{}", pem_wrap("ECH CONFIGS", config_buffer));
        print!("{}", pem_wrap("ECH KEYS", key_buffer));
    } else {
        println!(
            "ECH config list: \n{}",
            base64::engine::general_purpose::STANDARD.encode(config_buffer)
        );
        println!(
            "ECH server keys: \n{}",
            base64::engine::general_purpose::STANDARD.encode(key_buffer)
        );
    }
}

/// 执行 `xray tls ech [-i <keys>] [--serverName <name>] [--pem]`。
pub fn cmd_tls_ech(opts: &EchOpts) -> Result<(), String> {
    let config_buffer;
    let key_buffer;
    if opts.input.is_empty() {
        let private = random_bytes(32)?;
        let mut priv_arr = [0u8; 32];
        priv_arr.copy_from_slice(&private);
        let public = x25519_public_key(&priv_arr);
        let config = ech_config_bytes(&public, &opts.server_name);
        config_buffer = {
            let mut b = be16(config.len() as u16);
            b.extend_from_slice(&config);
            b
        };
        let mut kb = be16(private.len() as u16);
        kb.extend_from_slice(&private);
        kb.extend(be16(config.len() as u16));
        kb.extend_from_slice(&config);
        key_buffer = kb;
    } else {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&opts.input)
            .map_err(|_| "Failed to decode ECHServerKeys: base64 decode error".to_string())?;
        let sets =
            parse_ech_key_sets(&raw).map_err(|e| format!("Failed to decode ECHServerKeys: {e}"))?;
        let mut cb = Vec::new();
        for (_, config) in &sets {
            cb.extend(be16(config.len() as u16));
            cb.extend_from_slice(config);
        }
        config_buffer = cb;
        key_buffer = raw;
    }
    ech_output(&config_buffer, &key_buffer, opts.pem);
    Ok(())
}

// ---------------------------------------------------------------- tls ping

/// `xray tls ping [-ip <ip>] <domain[:port]>` 的参数。
pub struct PingOpts {
    pub target: String,
    pub ip: String,
}

fn split_host_port(target: &str) -> (String, u16) {
    // 对应 Go 的 net.SplitHostPort：失败就把整串当域名、端口取 443。
    if let Some((host, port)) = target.rsplit_once(':') {
        if let Ok(p) = port.parse::<u16>() {
            if !host.is_empty() {
                return (host.to_string(), p);
            }
        }
    }
    (target.to_string(), 443)
}

fn dns_matches(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    match pattern.strip_prefix("*.") {
        Some(rest) => {
            // Go 口径：通配符只顶一层标签，`*.a.com` 不匹配 `b.a.com` 也不匹配 `a.com`。
            if !host.ends_with(rest) || host.len() <= rest.len() + 1 {
                return false;
            }
            let head = &host[..host.len() - rest.len() - 1];
            host.as_bytes()[host.len() - rest.len() - 1] == b'.'
                && !head.is_empty()
                && !head.contains('.')
        }
        None => false,
    }
}

/// 复刻 Go `x509.Verify` 的错误优先级：hostname 检查先于链验证。
fn go_verify_error(code: i64, domain: &str, leaf: Option<&ChainCert>) -> String {
    let is_ip = domain.parse::<std::net::IpAddr>().is_ok();
    if let Some(leaf) = leaf {
        if is_ip {
            let ip: std::net::IpAddr = domain.parse().unwrap();
            if !leaf.ip_addresses.contains(&ip) {
                if leaf.ip_addresses.is_empty() {
                    return format!(
                        "x509: cannot validate certificate for {domain} because it doesn't contain any IP SANs"
                    );
                }
                let listed = leaf
                    .ip_addresses
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                return format!("x509: certificate is valid for {listed}, not {domain}");
            }
        } else if !leaf.dns_names.iter().any(|p| dns_matches(p, domain)) {
            let listed = if leaf.dns_names.is_empty() {
                "no names".to_string()
            } else {
                leaf.dns_names.join(", ")
            };
            return format!("x509: certificate is valid for {listed}, not {domain}");
        }
    }
    go_x509_reason_code(code)
}

fn go_x509_reason_code(code: i64) -> String {
    match code {
        10 => "x509: certificate has expired or is not yet valid".to_string(),
        18 | 19 | 20 | 21 | 24 => "x509: certificate signed by unknown authority".to_string(),
        _ => "x509: certificate signed by unknown authority".to_string(),
    }
}

fn go_x509_reason(code: i64, domain: &str, allowed: &[String]) -> String {
    match code {
        62 => format!(
            "x509: certificate is valid for {}, not {}",
            if allowed.is_empty() {
                "no names".to_string()
            } else {
                allowed.join(", ")
            },
            domain
        ),
        10 => "x509: certificate has expired or is not yet valid".to_string(),
        18 | 19 | 21 | 20 | 24 => "x509: certificate signed by unknown authority".to_string(),
        _ => format!("x509: certificate verification failed (openssl code {code})"),
    }
}

struct ChainCert {
    der: Vec<u8>,
    cn: String,
    dns_names: Vec<String>,
    ip_addresses: Vec<std::net::IpAddr>,
    sig_alg: String,
    pub_alg: String,
}

fn oid_string(oid: &x509_parser::oid_registry::Oid<'_>) -> String {
    oid.to_id_string()
}

fn signature_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.2.840.113549.1.1.11" => "SHA256-RSA",
        "1.2.840.113549.1.1.12" => "SHA384-RSA",
        "1.2.840.113549.1.1.13" => "SHA512-RSA",
        "1.2.840.113549.1.1.10" => "SHA256-RSAPSS",
        "1.2.840.113549.1.1.5" => "SHA1-RSA",
        "1.2.840.113549.1.1.4" => "MD5-RSA",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed25519",
        _ => "UnknownSignatureAlgorithm",
    }
    .to_string()
}

fn public_key_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.10045.2.1" => "ECDSA",
        "1.2.840.113549.1.1.1" => "RSA",
        "1.3.101.112" => "Ed25519",
        _ => "UnknownPublicKeyAlgorithm",
    }
    .to_string()
}

/// 由 DER 解析出 `tls ping` 需要的证书字段。
fn cert_from_der(der: &[u8]) -> Option<ChainCert> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    {
        let cn = common_name_of(&cert);
        let dns_names: Vec<String> = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .map(|san| {
                san.value
                    .general_names
                    .iter()
                    .filter(|g| matches!(g, x509_parser::extensions::GeneralName::DNSName(_)))
                    .filter_map(|g| match g {
                        x509_parser::extensions::GeneralName::DNSName(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let sig_alg = signature_algorithm_name(&oid_string(&cert.signature_algorithm.algorithm));
        let pub_alg =
            public_key_algorithm_name(&oid_string(&cert.public_key().algorithm.algorithm));
        let ip_addresses: Vec<std::net::IpAddr> = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .map(|san| {
                san.value
                    .general_names
                    .iter()
                    .filter_map(|g| match g {
                        x509_parser::extensions::GeneralName::IPAddress(b) => match b.len() {
                            4 => Some(std::net::IpAddr::from([b[0], b[1], b[2], b[3]])),
                            16 => {
                                let mut o = [0u8; 16];
                                o.copy_from_slice(b);
                                Some(std::net::IpAddr::from(o))
                            }
                            _ => None,
                        },
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(ChainCert {
            der: der.to_vec(),
            cn,
            dns_names,
            ip_addresses,
            sig_alg,
            pub_alg,
        })
    }
}

fn print_rows(rows: &[(String, String)]) {
    let width = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0) + 2;
    for (k, v) in rows {
        println!("{k:<width$}{v}");
    }
}

/// 执行 `xray tls ping [-ip <ip>] <domain[:port]>`。
///
/// 握手用本仓的 TLS 1.3 客户端，而不是系统的 `openssl s_client`：ClientHello 带
/// ML-KEM768 混合份额，与官方 `utls` 的 Chrome 指纹一样能谈成 `X25519MLKEM768`，
/// 所以 `TLS Post-Quantum key exchange` 一栏与官方一致（openssl 3.0 只会给 X25519）。
pub async fn cmd_tls_ping(opts: &PingOpts) -> Result<(), String> {
    let (domain, port) = split_host_port(&opts.target);
    println!("TLS ping:  {}", opts.target);
    let ip = if !opts.ip.is_empty() {
        match opts.ip.parse::<std::net::IpAddr>() {
            Ok(ip) => ip,
            Err(_) => return Err(format!("invalid IP: {}", opts.ip)),
        }
    } else {
        use std::net::ToSocketAddrs as _;
        let addrs = (domain.as_str(), { port })
            .to_socket_addrs()
            .map_err(|e| format!("Failed to resolve IP: {e}"))?;
        addrs
            .into_iter()
            .next()
            .map(|a| a.ip())
            .ok_or_else(|| format!("Failed to resolve IP: no address for {domain}"))?
    };
    let ip_text = match ip {
        std::net::IpAddr::V6(v) => format!("[{v}]"),
        std::net::IpAddr::V4(v) => v.to_string(),
    };
    println!("Using IP:  {ip_text}:{port}");

    for (label, sni) in [
        ("Pinging without SNI", None),
        ("Pinging with SNI", Some(domain.clone())),
    ] {
        println!("-------------------");
        println!("{label}");
        let addr = format!("{ip_text}:{port}");
        let tcp = match tokio::net::TcpStream::connect(&addr).await {
            Ok(t) => t,
            Err(e) => {
                println!("Handshake failure:  {e}");
                continue;
            }
        };
        // 与官方 `tls ping` 一致：只关心握手本身能否完成，不校验链。
        let tls = match crate::transport::tls13::connect_insecure(
            tcp,
            sni.as_deref().unwrap_or(""),
            None,
            None,
            true,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                println!("Handshake failure:  {e}");
                continue;
            }
        };
        let certs: Vec<ChainCert> = tls
            .peer_certs()
            .iter()
            .filter_map(|der| cert_from_der(der))
            .collect();
        let group = match tls.kex_group() {
            Some(0x11ec) => "X25519MLKEM768".to_string(),
            Some(0x001d) => "X25519".to_string(),
            Some(0x0017) => "CurveP256".to_string(),
            Some(0x0018) => "CurveP384".to_string(),
            Some(other) => format!("0x{other:04x}"),
            None => "RSA Exchange".to_string(),
        };
        drop(tls);
        if certs.is_empty() {
            println!("Handshake failure:  tls: server sent no certificate");
            continue;
        }
        println!("Handshake succeeded");
        let mut rows: Vec<(String, String)> = Vec::new();
        rows.push(("TLS Version:".to_string(), "TLS 1.3".to_string()));
        let pq = group.contains("MLKEM") || group.contains("Kyber");
        rows.push((
            "TLS Post-Quantum key exchange:".to_string(),
            format!("{pq} ({group})"),
        ));
        let total: usize = certs.iter().map(|c| c.der.len()).sum();
        rows.push((
            "Certificate chain's total length:".to_string(),
            format!("{total} (certs count: {})", certs.len()),
        ));
        let leaf = &certs[0];
        rows.push((
            "Cert's signature algorithm:".to_string(),
            leaf.sig_alg.clone(),
        ));
        rows.push((
            "Cert's publicKey algorithm:".to_string(),
            leaf.pub_alg.clone(),
        ));
        rows.push((
            "Cert's leaf SHA256:".to_string(),
            hex::encode(sha2::Sha256::digest(&leaf.der)),
        ));
        for ca in certs.iter().skip(1) {
            rows.push((
                format!("Cert's CA <{}> SHA256:", ca.cn),
                hex::encode(sha2::Sha256::digest(&ca.der)),
            ));
        }
        let names = leaf.dns_names.join(" ");
        rows.push(("Cert's allowed domains:".to_string(), format!("[{names}]")));
        print_rows(&rows);
    }
    println!("-------------------");
    println!("TLS ping finished");
    Ok(())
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
    fn ping_hostname_error_matches_go_priority() {
        let leaf = ChainCert {
            der: vec![1, 2, 3],
            cn: "example.com".to_string(),
            dns_names: vec!["example.com".to_string(), "*.example.com".to_string()],
            ip_addresses: vec![],
            sig_alg: "ECDSA-SHA256".to_string(),
            pub_alg: "ECDSA".to_string(),
        };
        assert_eq!(
            go_verify_error(18, "127.0.0.1", Some(&leaf)),
            "x509: cannot validate certificate for 127.0.0.1 because it doesn't contain any IP SANs"
        );
        assert_eq!(
            go_verify_error(18, "other.com", Some(&leaf)),
            "x509: certificate is valid for example.com, *.example.com, not other.com"
        );
        assert_eq!(
            go_verify_error(18, "example.com", Some(&leaf)),
            "x509: certificate signed by unknown authority"
        );
        assert!(dns_matches("*.example.com", "a.example.com"));
        assert!(!dns_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_matches("*.example.com", "example.com"));
    }

    #[test]
    fn ech_matches_official_keyset_roundtrip() {
        // 官方 `xray tls ech` 生成的一组 ECHServerKeys（base64 为官方 26.11.9 实际输出）。
        let keys = "ACCzu5c49TnYtPeZGNdHImvzA2FPhlZpkiIw1n3gEaeJmwBl/g0AYQAAIAAg1K0Kr9Thzk9vYY6Wz+A+jm0fxRaE46IYiqQGwiDBjzoAJAABAAEAAQACAAEAAwACAAEAAgACAAIAAwADAAEAAwACAAMAAwASY2xvdWRmbGFyZS1lY2guY29tAAA=";
        let raw = base64::engine::general_purpose::STANDARD
            .decode(keys)
            .unwrap();
        let sets = parse_ech_key_sets(&raw).unwrap();
        assert_eq!(sets.len(), 1);
        let (priv_key, config) = &sets[0];
        assert_eq!(priv_key.len(), 32);
        // 用该私钥重算公钥，应与 config 内嵌公钥一致（配置里第 5..37 字节）。
        let mut arr = [0u8; 32];
        arr.copy_from_slice(priv_key);
        let public = x25519_public_key(&arr);
        assert_eq!(&config[9..9 + 32], &public[..]);
        // 用官方 serverName 重建 config，应与官方字节完全相同。
        assert_eq!(
            &ech_config_bytes(&public, "cloudflare-ech.com")[..],
            &config[..]
        );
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

    #[test]
    fn der_len_encodes_short_and_long_form() {
        assert_eq!(der_len(0), vec![0x00]);
        assert_eq!(der_len(127), vec![0x7f]);
        assert_eq!(der_len(128), vec![0x81, 0x80]);
        assert_eq!(der_len(255), vec![0x81, 0xff]);
        assert_eq!(der_len(256), vec![0x82, 0x01, 0x00]);
        assert_eq!(der_len(65535), vec![0x82, 0xff, 0xff]);
        assert_eq!(der_len(65536), vec![0x83, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn der_tlv_combinators() {
        assert_eq!(tlv(0x04, &[1, 2]), vec![0x04, 0x02, 0x01, 0x02]);
        assert_eq!(cat(&[vec![1, 2], vec![3]]), vec![1, 2, 3]);
        assert_eq!(cat(&[]), Vec::<u8>::new());
        assert_eq!(oid(&[0x55, 0x04, 0x03]), vec![0x06, 0x03, 0x55, 0x04, 0x03]);
        assert_eq!(octet(&[0xaa]), vec![0x04, 0x01, 0xaa]);
        // seq 包裹：0x30 + 长度 + 内部 TLV。
        let s = seq(&[oid(&[0x55, 0x04, 0x03])]);
        assert_eq!(s[0], 0x30);
        assert_eq!(s[1], 5);
        assert_eq!(&s[2..], &[0x06, 0x03, 0x55, 0x04, 0x03]);
    }

    #[test]
    fn der_boolean_and_bit_string() {
        assert_eq!(boolean(true), vec![0x01, 0x01, 0xff]);
        assert_eq!(boolean(false), vec![0x01, 0x01, 0x00]);
        assert_eq!(bit_string(&[0x80], 0), vec![0x03, 0x02, 0x00, 0x80]);
        assert_eq!(bit_string(&[0x80], 3), vec![0x03, 0x02, 0x03, 0x80]);
    }

    #[test]
    fn der_integer_positive_strips_leading_zero_and_adds_sign() {
        assert_eq!(integer_positive(&[0x01]), vec![0x02, 0x01, 0x01]);
        assert_eq!(integer_positive(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(
            integer_positive(&[0x00, 0x00, 0x01]),
            vec![0x02, 0x01, 0x01]
        );
        assert_eq!(
            integer_positive(&[0x00, 0x80]),
            vec![0x02, 0x02, 0x00, 0x80]
        );
    }

    #[test]
    fn der_dir_string_picks_printable_or_utf8() {
        // 纯 ASCII 可打印字符（含空格/逗号/冒号）→ PrintableString 0x13。
        assert_eq!(dir_string("Xray Inc, :")[0], 0x13);
        // 非 ASCII → UTF8String 0x0c。
        assert_eq!(dir_string("中文")[0], 0x0c);
        // 空串走 UTF8（printable 要求非空），body 为空。
        assert_eq!(dir_string(""), vec![0x0c, 0x00]);
        // 不允许的符号（!）也归 UTF8。
        assert_eq!(dir_string("a!b")[0], 0x0c);
    }

    #[test]
    fn der_name_org_before_cn_and_skips_empty() {
        let n = name("Org", "CN");
        assert_eq!(n[0], 0x30); // 外层 SEQUENCE
        let o_pos = n.windows(3).position(|w| w == [0x55, 0x04, 0x0a]).unwrap();
        let c_pos = n.windows(3).position(|w| w == [0x55, 0x04, 0x03]).unwrap();
        assert!(o_pos < c_pos, "Organization 必须在 CommonName 之前");
        // 仅 CN：不含 OID_O。
        let only_cn = name("", "CN");
        assert!(only_cn.windows(3).all(|w| w != [0x55, 0x04, 0x0a]));
        assert!(only_cn.windows(3).any(|w| w == [0x55, 0x04, 0x03]));
        // 都空 → 空 SEQUENCE。
        assert_eq!(name("", ""), vec![0x30, 0x00]);
    }

    #[test]
    fn utc_time_epoch_uses_utctime_tag() {
        let encoded = utc_time(SystemTime::UNIX_EPOCH);
        // 1970-01-01 00:00:00Z → "700101000000Z"（13 字节），UTCTime tag 0x17。
        assert_eq!(encoded[0], 0x17);
        assert_eq!(encoded[1], 13);
        assert_eq!(&encoded[2..], b"700101000000Z");
    }

    #[test]
    fn be16_encodes_big_endian() {
        assert_eq!(be16(0x1234), vec![0x12, 0x34]);
        assert_eq!(be16(0), vec![0x00, 0x00]);
        assert_eq!(be16(0xffff), vec![0xff, 0xff]);
    }

    #[test]
    fn parse_duration_units_and_errors() {
        assert_eq!(parse_duration("30s").unwrap(), 30);
        assert_eq!(parse_duration("1h30m").unwrap(), 5400);
        assert_eq!(parse_duration("240h").unwrap(), 864000);
        assert_eq!(parse_duration("1.5h").unwrap(), 5400);
        assert_eq!(parse_duration("1000000000").unwrap(), 1); // 裸数字按 ns
        assert_eq!(parse_duration("+5s").unwrap(), 5);
        // 错误：空串、负号、无数字、未知单位、数字段后接无单位段。
        assert!(parse_duration("").is_err());
        assert!(parse_duration("-5s").is_err());
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("1x").is_err());
        assert!(parse_duration("1s2").is_err());
    }

    #[test]
    fn flag_value_inline_takes_precedence_and_argv_advances() {
        let argv = vec!["--cert".to_string(), "a.pem".to_string()];
        let mut i = 0usize;
        assert_eq!(flag_value(&argv, &mut i, None, "--cert").unwrap(), "a.pem");
        assert_eq!(i, 1);
        // inline 优先且不推进索引。
        let mut j = 5usize;
        assert_eq!(
            flag_value(&argv, &mut j, Some("x.pem".into()), "--cert").unwrap(),
            "x.pem"
        );
        assert_eq!(j, 5);
        // 缺参数（索引已在末尾）报错。
        let mut k = 1usize;
        assert!(flag_value(&argv, &mut k, None, "--cert").is_err());
    }

    #[test]
    fn parse_bool_accepts_go_values() {
        for t in ["1", "t", "T", "true", "TRUE", "True"] {
            assert_eq!(parse_bool(t), Ok(true), "{t}");
        }
        for t in ["0", "f", "F", "false", "FALSE", "False"] {
            assert_eq!(parse_bool(t), Ok(false), "{t}");
        }
        assert!(parse_bool("yes").is_err());
        assert!(parse_bool("2").is_err());
        assert!(parse_bool("").is_err());
    }

    #[test]
    fn split_host_port_falls_back_to_443() {
        assert_eq!(
            split_host_port("example.com:443"),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            split_host_port("1.2.3.4:8443"),
            ("1.2.3.4".to_string(), 8443)
        );
        assert_eq!(split_host_port("host:0"), ("host".to_string(), 0));
        // 无端口 / 空 host / 坏端口 / 超范围：整串当域名，默认 443。
        assert_eq!(
            split_host_port("example.com"),
            ("example.com".to_string(), 443)
        );
        assert_eq!(split_host_port(":443"), (":443".to_string(), 443));
        assert_eq!(
            split_host_port("example.com:bad"),
            ("example.com:bad".to_string(), 443)
        );
        assert_eq!(
            split_host_port("example.com:99999"),
            ("example.com:99999".to_string(), 443)
        );
        // IPv6 保留方括号（本简化版不去括号）。
        assert_eq!(split_host_port("[::1]:443"), ("[::1]".to_string(), 443));
    }

    #[test]
    fn dns_matches_exact_and_single_label_wildcard() {
        assert!(dns_matches("a.com", "a.com"));
        assert!(!dns_matches("a.com", "b.com"));
        // 非通配 pattern 不做后缀匹配。
        assert!(!dns_matches("a.com", "x.a.com"));
        // 通配只顶一层标签：xa.com 缺少标签分隔点，不匹配。
        assert!(!dns_matches("*.a.com", "xa.com"));
        assert!(dns_matches("*.a.com", "x.a.com"));
        assert!(dns_matches("*.com", "a.com"));
        // 裸域不匹配通配。
        assert!(!dns_matches("*.a.com", "a.com"));
        // 空 pattern 精确匹配空 host。
        assert!(dns_matches("", ""));
    }

    #[test]
    fn go_x509_reason_maps_code_and_allowed_list() {
        assert_eq!(
            go_x509_reason(62, "d.com", &["a.com".into(), "b.com".into()]),
            "x509: certificate is valid for a.com, b.com, not d.com"
        );
        assert_eq!(
            go_x509_reason(62, "d.com", &[]),
            "x509: certificate is valid for no names, not d.com"
        );
        assert_eq!(
            go_x509_reason(10, "d.com", &[]),
            "x509: certificate has expired or is not yet valid"
        );
        assert_eq!(
            go_x509_reason(18, "d.com", &[]),
            "x509: certificate signed by unknown authority"
        );
        assert_eq!(
            go_x509_reason(24, "d.com", &[]),
            "x509: certificate signed by unknown authority"
        );
        assert_eq!(
            go_x509_reason(99, "d.com", &[]),
            "x509: certificate verification failed (openssl code 99)"
        );
    }

    #[test]
    fn algorithm_names_map_known_oids() {
        assert_eq!(
            signature_algorithm_name("1.2.840.10045.4.3.2"),
            "ECDSA-SHA256"
        );
        assert_eq!(
            signature_algorithm_name("1.2.840.10045.4.3.3"),
            "ECDSA-SHA384"
        );
        assert_eq!(
            signature_algorithm_name("1.2.840.10045.4.3.4"),
            "ECDSA-SHA512"
        );
        assert_eq!(
            signature_algorithm_name("1.2.840.113549.1.1.11"),
            "SHA256-RSA"
        );
        assert_eq!(
            signature_algorithm_name("1.2.840.113549.1.1.12"),
            "SHA384-RSA"
        );
        assert_eq!(
            signature_algorithm_name("1.2.840.113549.1.1.13"),
            "SHA512-RSA"
        );
        assert_eq!(
            signature_algorithm_name("1.2.840.113549.1.1.10"),
            "SHA256-RSAPSS"
        );
        assert_eq!(signature_algorithm_name("1.2.840.113549.1.1.5"), "SHA1-RSA");
        assert_eq!(signature_algorithm_name("1.2.840.113549.1.1.4"), "MD5-RSA");
        assert_eq!(signature_algorithm_name("1.3.101.112"), "Ed25519");
        assert_eq!(signature_algorithm_name("1.3.101.113"), "Ed25519");
        assert_eq!(
            signature_algorithm_name("1.2.3.4"),
            "UnknownSignatureAlgorithm"
        );
        assert_eq!(public_key_algorithm_name("1.2.840.10045.2.1"), "ECDSA");
        assert_eq!(public_key_algorithm_name("1.2.840.113549.1.1.1"), "RSA");
        assert_eq!(public_key_algorithm_name("1.3.101.112"), "Ed25519");
        assert_eq!(
            public_key_algorithm_name("1.2.3.4"),
            "UnknownPublicKeyAlgorithm"
        );
    }
}

#[cfg(test)]
mod pem_wrap_gap_tests {
    use super::*;

    #[test]
    fn pw_empty_and_short_der_layout() {
        // 空 DER：只有 BEGIN/END 两行，无 base64 体。
        assert_eq!(
            pem_wrap("TEST", b""),
            "-----BEGIN TEST-----\n-----END TEST-----\n"
        );
        // 5 字节 "hello" 的标准 base64 为 aGVsbG8=，单行体。
        assert_eq!(
            pem_wrap("TEST", b"hello"),
            "-----BEGIN TEST-----\naGVsbG8=\n-----END TEST-----\n"
        );
    }

    #[test]
    fn pw_wraps_long_base64_at_64_columns() {
        let der = vec![0xABu8; 100];
        let out = pem_wrap("TEST", &der);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "-----BEGIN TEST-----");
        assert_eq!(*lines.last().unwrap(), "-----END TEST-----");
        let body_lines = &lines[1..lines.len() - 1];
        // 100 字节 → 136 个 base64 字符，折成 64+64+8 三行。
        assert_eq!(body_lines.len(), 3);
        assert_eq!(body_lines[0].len(), 64);
        assert_eq!(body_lines[1].len(), 64);
        assert_eq!(body_lines[2].len(), 8);
        let body = body_lines.concat();
        assert_eq!(body, base64::engine::general_purpose::STANDARD.encode(&der));
    }

    #[test]
    fn pw_exact_64_char_boundary() {
        // 48 字节 → 64 个 base64 字符，恰好一行。
        let out48 = pem_wrap("T", &[0u8; 48]);
        let l48: Vec<&str> = out48.lines().collect();
        assert_eq!(l48.len(), 3);
        assert_eq!(l48[1].len(), 64);
        // 49 字节 → 68 字符，折成 64+4 两行。
        let out49 = pem_wrap("T", &[0u8; 49]);
        let l49: Vec<&str> = out49.lines().collect();
        assert_eq!(l49.len(), 4);
        assert_eq!(l49[1].len(), 64);
        assert_eq!(l49[2].len(), 4);
    }

    #[test]
    fn pw_roundtrip_all_byte_values() {
        let der: Vec<u8> = (0u8..=255).collect();
        let out = pem_wrap("CERTIFICATE", &der);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "-----BEGIN CERTIFICATE-----");
        assert_eq!(*lines.last().unwrap(), "-----END CERTIFICATE-----");
        let body = lines[1..lines.len() - 1].concat();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap();
        assert_eq!(decoded, der);
    }
}
