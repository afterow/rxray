//! 传输层构建期校验：warp/kcp/xhttp/tls 等。

#![allow(unused_imports)]

use crate::*;

/// warp 的 PEM/base64 解码（Go `base64.StdEncoding` 口径）。
pub(crate) fn warp_b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Go `base64.StdEncoding` 口径：非法字符报其下标，长度不是 4 的倍数报 0。
pub(crate) fn warp_b64_illegal(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Some(0);
    }
    // 官方 `decodeWarpKey` 只用 `base64.StdEncoding`：非法字符与长度问题都由 Go 的
    // decoder 自己定位（`len % 4 == 1` 落在最后一个四元组，如 21 个字符报到 20）。
    crate::app::validate::go_b64_corrupt_index(b, false, true)
}

// 错误定位辅助，只在报错分支使用。
#[allow(dead_code)]
pub(crate) fn warp_b64_pos(s: &str) -> usize {
    let b = s.as_bytes();
    for (i, c) in b.iter().enumerate() {
        let ok = c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/' || *c == b'=';
        if !ok {
            return i;
        }
    }
    b.len().saturating_sub(1)
}

pub(crate) fn warp_pem_body(s: &str) -> String {
    let mut b64 = String::new();
    let mut body = false;
    for line in s.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN") {
            body = true;
            continue;
        }
        if l.starts_with("-----END") {
            break;
        }
        if body && !l.is_empty() && !l.contains(':') {
            b64.push_str(l);
        }
    }
    b64
}

/// 解析一个 DER TLV，返回 `(tag, value, 整个 TLV 的长度)`。
pub(crate) fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], usize)> {
    if b.len() < 2 {
        return None;
    }
    let tag = b[0];
    let mut i = 1;
    let l0 = b[i];
    i += 1;
    let len = if l0 & 0x80 == 0 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < i + n {
            return None;
        }
        let mut l = 0usize;
        for k in 0..n {
            l = (l << 8) | b[i + k] as usize;
        }
        i += n;
        l
    };
    if b.len() < i + len {
        return None;
    }
    Some((tag, &b[i..i + len], i + len))
}

/// 把一个 DER SEQUENCE 的 body 拆成 `(tag, value)` 列表。
pub(crate) fn der_list(b: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let (t, v, n) = der_tlv(&b[i..])?;
        if n == 0 {
            return None;
        }
        out.push((t, v));
        i += n;
    }
    Some(out)
}

/// DER OBJECT IDENTIFIER 转点分字符串。
pub(crate) fn der_oid(v: &[u8]) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    let mut parts = vec![(v[0] / 40) as u64, (v[0] % 40) as u64];
    let mut cur: u64 = 0;
    let mut open = false;
    for &b in &v[1..] {
        cur = (cur << 7) | (b & 0x7f) as u64;
        open = true;
        if b & 0x80 == 0 {
            parts.push(cur);
            cur = 0;
            open = false;
        }
    }
    if open {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

pub(crate) const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WarpKeyKind {
    /// 结构不合法（Go 侧 `ParsePKCS8PrivateKey` 会失败）。
    Invalid,
    /// 结构合法但不是 ECDSA 私钥。
    NonEc,
    /// 结构合法且是 ECDSA 私钥，值为曲线 OID。
    Ec(String),
}

/// SEC1 `ECPrivateKey` 的曲线判定；解析失败返回 `None`。
/// 官方 `ParseECPrivateKey`：`version` 必须为 1，曲线 OID 缺省按 P-256 处理。
pub(crate) fn curve_key_len(curve: &str) -> Option<usize> {
    match curve {
        OID_PRIME256V1 => Some(32),
        "1.3.132.0.34" => Some(48),
        "1.3.132.0.35" => Some(66),
        _ => None,
    }
}

pub(crate) fn sec1_curve(der: &[u8]) -> Option<String> {
    let (curve, key_len) = sec1_curve_opt(der)?;
    let curve = curve.unwrap_or_else(|| OID_PRIME256V1.to_string());
    if curve_key_len(&curve)? != key_len {
        return None;
    }
    Some(curve)
}

/// SEC1 `ECPrivateKey` 的 `(曲线 OID, 私钥长度)`，曲线字段缺省返回 `None`。
pub(crate) fn sec1_curve_opt(der: &[u8]) -> Option<(Option<String>, usize)> {
    let (t, body, _) = der_tlv(der)?;
    if t != 0x30 {
        return None;
    }
    let items = der_list(body)?;
    if items.len() < 2 || items[0].0 != 0x02 || items[0].1 != [1] {
        return None;
    }
    if items[1].0 != 0x04 {
        return None;
    }
    let key = items[1].1;
    let mut curve: Option<String> = None;
    for &(t, v) in &items[2..] {
        match t {
            0xa0 => {
                let inner = der_list(v)?;
                if inner.len() != 1 || inner[0].0 != 0x06 {
                    return None;
                }
                curve = Some(der_oid(inner[0].1)?);
            }
            0xa1 => {
                let inner = der_list(v)?;
                if inner.len() != 1 || inner[0].0 != 0x03 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some((curve, key.len()))
}

/// 官方 `ParsePKCS8PrivateKey` 的最小口径：仅认 RSA/EC/Ed25519/X25519/Ed448/X448/ECDH。
pub(crate) fn pkcs8_kind(der: &[u8]) -> WarpKeyKind {
    let Some((t, body, _)) = der_tlv(der) else {
        return WarpKeyKind::Invalid;
    };
    if t != 0x30 {
        return WarpKeyKind::Invalid;
    }
    let Some(items) = der_list(body) else {
        return WarpKeyKind::Invalid;
    };
    if items.len() != 3 || items[0].0 != 0x02 || items[1].0 != 0x30 || items[2].0 != 0x04 {
        return WarpKeyKind::Invalid;
    }
    if !items[0].1.iter().all(|&b| b == 0) {
        return WarpKeyKind::Invalid;
    }
    let Some(alg) = der_list(items[1].1) else {
        return WarpKeyKind::Invalid;
    };
    if alg.is_empty() || alg[0].0 != 0x06 {
        return WarpKeyKind::Invalid;
    }
    let Some(oid) = der_oid(alg[0].1) else {
        return WarpKeyKind::Invalid;
    };
    match oid.as_str() {
        "1.2.840.10045.2.1" => {
            if alg.len() != 2 || alg[1].0 != 0x06 {
                return WarpKeyKind::Invalid;
            }
            let Some(curve) = der_oid(alg[1].1) else {
                return WarpKeyKind::Invalid;
            };
            // 内层 SEC1 也必须可解析；内层缺省曲线时按外层曲线处理。
            match sec1_curve_opt(items[2].1) {
                Some((None, len)) if curve_key_len(&curve) == Some(len) => WarpKeyKind::Ec(curve),
                Some((Some(inner), len))
                    if inner == curve && curve_key_len(&curve) == Some(len) =>
                {
                    WarpKeyKind::Ec(curve)
                }
                _ => WarpKeyKind::Invalid,
            }
        }
        "1.2.840.113549.1.1.1"
        | "1.3.101.112"
        | "1.3.101.110"
        | "1.3.101.113"
        | "1.3.101.111"
        | "1.3.132.1.12" => WarpKeyKind::NonEc,
        _ => WarpKeyKind::Invalid,
    }
}

/// 官方 `parseWarpPrivateKey` 的判定结果：`Ok` 为 P-256，`Err` 为上报文案。
pub(crate) fn warp_private_key_check(der: &[u8]) -> Result<(), &'static str> {
    const NOT_P256: &str = "not an ECDSA P-256 key";
    const NEITHER: &str = "neither a PKCS #8 nor a SEC 1 private key";
    match pkcs8_kind(der) {
        WarpKeyKind::Ec(c) => {
            if c == OID_PRIME256V1 {
                Ok(())
            } else {
                Err(NOT_P256)
            }
        }
        WarpKeyKind::NonEc => Err(NOT_P256),
        WarpKeyKind::Invalid => match sec1_curve(der) {
            Some(c) if c == OID_PRIME256V1 => Ok(()),
            Some(_) => Err(NOT_P256),
            None => Err(NEITHER),
        },
    }
}

/// 复刻 Go `encoding/asn1` 的 tag 不匹配报错（`structuralError` + 字段信息）。
pub(crate) fn go_asn1_tag_mismatch(
    expect: u8,
    actual: u8,
    actual_len: usize,
    offset: usize,
    field: &str,
) -> String {
    let class = actual >> 6;
    let tag = actual & 0x1f;
    let compound = actual & 0x20 != 0;
    format!(
        "asn1: structure error: tags don't match ({expect} vs {{class:{class} tag:{tag} length:{actual_len} isCompound:{compound}}}) \
{{optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}} {field} @{offset}"
    )
}

/// 官方 `x509.ParsePKIXPublicKey` 的最小口径：只认结构合法的 SPKI，
/// 算法限 RSA/ECDSA/Ed25519（与 Go `parsePublicKey` 一致）。
pub(crate) fn warp_public_key_check(der: &[u8]) -> Result<(), String> {
    const BAD: &str = "not a PKIX public key";
    let Some((t, body, total)) = der_tlv(der) else {
        return Err(BAD.to_string());
    };
    if t != 0x30 {
        // 顶层不是 SEQUENCE：Go 在解 `x509.publicKeyInfo` 的第一个字段时报 tag 不匹配。
        return Err(format!(
            "{BAD} > {}",
            // Go 先读 TLV 头（消耗两字节）再比对 tag，故偏移取头部长度。
            go_asn1_tag_mismatch(16, t, body.len(), total - body.len(), "publicKeyInfo")
        ));
    }
    let hdr = total.saturating_sub(body.len());
    let Some((t0, v0, n0)) = der_tlv(body) else {
        return Err(BAD.to_string());
    };
    if t0 != 0x30 {
        return Err(format!(
            "{BAD} > {}",
            go_asn1_tag_mismatch(16, t0, v0.len(), hdr, "AlgorithmIdentifier")
        ));
    }
    let tail = &body[n0..];
    let Some((t1, _v1, _n1)) = der_tlv(tail) else {
        return Err(BAD.to_string());
    };
    if t1 != 0x03 {
        return Err(format!(
            "{BAD} > {}",
            go_asn1_tag_mismatch(3, t1, 0, hdr + n0, "PublicKey")
        ));
    }
    let Some(alg) = der_list(v0) else {
        return Err(BAD.to_string());
    };
    if alg.is_empty() || alg[0].0 != 0x06 {
        return Err(BAD.to_string());
    }
    let Some(oid) = der_oid(alg[0].1) else {
        return Err(BAD.to_string());
    };
    match oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.10045.2.1" | "1.3.101.112" => Ok(()),
        _ => Err(format!("{BAD} > asn1: unknown public key algorithm")),
    }
}

/// 官方 `MasqueConfig.Build` 的 `warp` 校验（批次 272 抓 `-test` 文本）：
/// `privateKey` 必须是 ECDSA P-256 私钥（PKCS#8 或 SEC1 PEM），`publicKey` 必须是
/// PKIX 公钥，`address` 必须给出（IPv4/IPv6 各至多一个）。
pub(crate) fn check_masque_warp(ss: &config::StreamSettings) -> Result<(), String> {
    if ss.network.as_deref() != Some("masque") {
        return Ok(());
    }
    let Some(ms) = ss.masque_settings.as_ref() else {
        return Ok(());
    };
    let Some(w) = ms.warp.as_ref() else {
        return Ok(());
    };
    let fail = |d: String| -> Result<(), String> {
        Err(format!(
            "infra/conf: Failed to build MASQUE config. > infra/conf: {d}"
        ))
    };
    let nonempty = |v: &Option<String>| v.as_deref().map(|x| !x.is_empty()).unwrap_or(false);
    if nonempty(&ms.user) || nonempty(&ms.pass) {
        return fail("\"user\" and \"pass\" can't be used with \"warp\"".to_string());
    }
    // privateKey
    let pk = w.private_key.clone().unwrap_or_default();
    let pk = pk.trim().to_string();
    if pk.is_empty() {
        return fail("invalid \"privateKey\" in \"warp\" > infra/conf: empty key".to_string());
    }
    let body = if pk.contains("-----BEGIN") {
        warp_pem_body(&pk)
    } else {
        pk.clone()
    };
    if let Some(pos) = warp_b64_illegal(&body) {
        return fail(format!(
            "invalid \"privateKey\" in \"warp\" > infra/conf: neither PEM nor base64 > illegal base64 data at input byte {pos}"
        ));
    }
    let der = warp_b64_decode(&body).unwrap_or_default();
    if let Err(msg) = warp_private_key_check(&der) {
        return fail(format!(
            "invalid \"privateKey\" in \"warp\" > infra/conf: {msg}"
        ));
    }
    // publicKey
    let pubk = w.public_key.clone().unwrap_or_default();
    let pubk = pubk.trim().to_string();
    if pubk.is_empty() {
        return fail("invalid \"publicKey\" in \"warp\" > infra/conf: empty key".to_string());
    }
    let pbody = if pubk.contains("-----BEGIN") {
        warp_pem_body(&pubk)
    } else {
        pubk.clone()
    };
    if let Some(pos) = warp_b64_illegal(&pbody) {
        return fail(format!(
            "invalid \"publicKey\" in \"warp\" > infra/conf: neither PEM nor base64 > illegal base64 data at input byte {pos}"
        ));
    }
    let pder = warp_b64_decode(&pbody).unwrap_or_default();
    if let Err(msg) = warp_public_key_check(&pder) {
        return fail(format!(
            "invalid \"publicKey\" in \"warp\" > infra/conf: {msg}"
        ));
    }
    // address
    let addrs = w.address.clone().unwrap_or_default();
    if addrs.is_empty() {
        return fail("\"address\" in \"warp\" is not set".to_string());
    }
    let mut v4 = false;
    let mut v6 = false;
    for a in &addrs {
        let (ip_text, prefix) = match a.split_once('/') {
            Some((x, p)) => (x, Some(p)),
            None => (a.as_str(), None),
        };
        let ip: std::net::IpAddr = match ip_text.parse() {
            Ok(v) => v,
            Err(_) => return fail(format!("invalid \"address\" in \"warp\": {a}")),
        };
        let full: u32 = if ip.is_ipv4() { 32 } else { 128 };
        if let Some(p) = prefix {
            match p.parse::<u32>() {
                Ok(v) if v <= full => {}
                _ => return fail(format!("invalid \"address\" in \"warp\": {a}")),
            }
        }
        if ip.is_ipv4() {
            if v4 {
                return fail(
                    "\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address"
                        .to_string(),
                );
            }
            v4 = true;
        } else {
            if v6 {
                return fail(
                    "\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address"
                        .to_string(),
                );
            }
            v6 = true;
        }
    }
    Ok(())
}

/// 官方 `xdrive.Config.Build`：按 `service` 分派校验（批次 282 实测顺序与文案）。
/// 官方 xdrive transport 的出站前置条件（`transport/internet/xdrive` + `infra/conf`）。
pub(crate) fn check_xdrive_transport_out(
    o: &config::Outbound,
    st: &config::OutSettings,
) -> Result<(), String> {
    if o.protocol != "vless" {
        return Err("the xdrive transport can only be used by VLESS".into());
    }
    let vnexts = out_vnexts(st);
    let enc = vnexts
        .first()
        .and_then(|v| v.users.first())
        .map(|u| {
            u.encryption
                .clone()
                .filter(|e| !e.is_empty())
                .or_else(|| st.encryption.clone())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    // v26.12.22 的 `validateXDrive`：`flow` 先判，随后是 encryption；mux 不再是前置
    // 要求——没有 `settings.multiplex` 时官方直接补一条 `MaxInnerConns=128` 的池，
    // 只拒绝 `xudpProxyUDP443:"skip"`；最后判 `testpre`。
    let flow = vnexts
        .first()
        .and_then(|v| v.users.first())
        .map(|u| u.flow.clone())
        .filter(|f| !f.is_empty())
        .or_else(|| st.flow.clone().filter(|f| !f.is_empty()))
        .unwrap_or_default();
    if !flow.is_empty() {
        return Err("the xdrive transport doesn't support VLESS \"flow\"".into());
    }
    if enc.is_empty() || enc == "none" {
        return Err(
            "the xdrive transport needs VLESS \"encryption\", run \"xray vlessenc\" to get one"
                .into(),
        );
    }
    if st.reverse.is_none()
        && st
            .multiplex
            .as_ref()
            .and_then(|m| m.xudp_proxy_udp_443.as_deref())
            == Some("skip")
    {
        return Err("the xdrive transport does not support \"xudpProxyUDP443\":\"skip\"".into());
    }
    if st.testpre.unwrap_or(0) != 0 {
        return Err("the xdrive transport doesn't support VLESS \"testpre\"".into());
    }
    Ok(())
}

/// Go `httpguts.ValidHeaderFieldValue`：除 `\t` 之外的控制字符非法。
fn valid_header_field_value(s: &str) -> bool {
    !s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// 近似 Go `url.Parse` + `u.Hostname()`：返回 hostname（去 userinfo、端口、IPv6 方括号）。
/// 形态不合法（含空白/控制字符、scheme 非 http(s)、opaque、空主机、带凭据或查询/片段）
/// 时返回 `None`。
fn s3_endpoint_host(endpoint: &str) -> Option<String> {
    if endpoint.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return None;
    }
    let (scheme, rest) = endpoint.split_once(':')?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = rest.strip_prefix("//")?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..auth_end];
    if auth.is_empty() || auth.contains('@') {
        return None;
    }
    let host = match auth.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.0.to_string(),
        None => auth.split(':').next().unwrap_or("").to_string(),
    };
    if host.is_empty() {
        return None;
    }
    let tail = &rest[auth_end..];
    if tail.contains('?') || tail.contains('#') {
        return None;
    }
    Some(host)
}

pub(crate) fn check_xdrive_build(ss: &config::StreamSettings) -> Result<(), String> {
    let Some(x) = ss.xdrive_settings.as_ref() else {
        return Ok(());
    };
    let head = "infra/conf: Failed to build XDRIVE config. > ";
    // 官方仍接受 legacy 写法 `"service": "Google Drive"`：先打弃用提示，再按
    // `google-drive` 同一套规则校验（批次 302 对拍抓到——本仓原先当成未知 service）。
    let raw_service = x.service.as_deref().unwrap_or("");
    let service = if raw_service == "Google Drive" {
        deprecated_feature_before_removal(
            "\"service\": \"Google Drive\"",
            "\"service\": \"google-drive\"",
        );
        "google-drive"
    } else {
        raw_service
    };
    match service {
        "google-drive" => {
            if x.secrets.len() != 3 {
                return Err(format!(
                    "{head}infra/conf: Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                ));
            }
        }
        "template" => {
            if x.template.is_none() {
                return Err(format!("{head}infra/conf: service \"template\" needs a \"template\" object"));
            }
        }
        "s3" => {
            let Some(s3) = x.s3.as_ref() else {
                return Err(format!("{head}infra/conf: service \"s3\" needs an \"s3\" object"));
            };
            let field = |k: &str| s3.get(k).and_then(|v| v.as_str()).unwrap_or("");
            let endpoint = field("endpoint");
            // 官方 `url.Parse` 的形态 + `u.Hostname()` 非空，且无凭据/查询/片段/opaque。
            let Some(host) = s3_endpoint_host(endpoint) else {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 endpoint must be an http(s) URL without credentials, query or fragment"
                ));
            };
            let region = field("region");
            if !valid_header_field_value(region)
                || region
                    .chars()
                    .any(|c| c == '/' || c == ',' || c == ' ' || c == '\t')
            {
                return Err(format!(
                    "{head}transport/internet/xdrive: invalid S3 signing region"
                ));
            }
            let bucket = field("bucket");
            if !crate::transport::xdrive_s3::valid_s3_name(bucket) || bucket.contains('/') {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 needs a bucket name without path separators"
                ));
            }
            // 官方 conf 层 `PathStyle *bool` 缺省按 true（path-style）。
            let path_style = s3
                .get("pathStyle")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if !path_style {
                if host.parse::<std::net::IpAddr>().is_ok() {
                    return Err(format!(
                        "{head}transport/internet/xdrive: S3 virtual-hosted addressing requires a DNS endpoint"
                    ));
                }
                let bad_chars = !bucket
                    .trim_matches(|c: char| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'
                    })
                    .is_empty();
                if bad_chars
                    || bucket.contains("..")
                    || bucket.starts_with('.')
                    || bucket.ends_with('.')
                {
                    return Err(format!(
                        "{head}transport/internet/xdrive: S3 virtual-hosted addressing requires a DNS-compatible bucket name"
                    ));
                }
            }
            // 官方只去掉一个尾部 `/` 再按 name 规则校验。
            let raw_folder = x.remote_folder.as_deref().unwrap_or("");
            let folder = raw_folder.strip_suffix('/').unwrap_or(raw_folder);
            if !crate::transport::xdrive_s3::valid_s3_name(folder) {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 remoteFolder must be a nonempty relative prefix without empty, '.' or '..' components"
                ));
            }
            if x.secrets.len() < 2
                || x.secrets.len() > 3
                || x.secrets[0].is_empty()
                || x.secrets[1].is_empty()
            {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 needs AccessKeyID, SecretAccessKey and optionally SessionToken in secrets"
                ));
            }
            if x.secrets.iter().any(|v| !valid_header_field_value(v)) {
                return Err(format!(
                    "{head}transport/internet/xdrive: invalid S3 secret"
                ));
            }
            if x.secrets[0]
                .chars()
                .any(|c| c == '/' || c == ',' || c == ' ' || c == '\t')
            {
                return Err(format!(
                    "{head}transport/internet/xdrive: invalid S3 AccessKeyID"
                ));
            }
        }
        "local" => {}
        other => {
            return Err(format!(
                "{head}infra/conf: unknown \"service\": \"{other}\", use \"google-drive\", \"template\", \"s3\" or \"local\""
            ))
        }
    }
    Ok(())
}

/// 官方 `kcp.Config.Build` 的四条校验（顺序：mtu → tti → cwnd → window）。
pub(crate) fn check_kcp_build(ss: &config::StreamSettings) -> Result<(), String> {
    let Some(k) = ss.kcp_settings.as_ref() else {
        return Ok(());
    };
    let mtu = k.mtu.unwrap_or(1350);
    if mtu < 21 {
        return Err(
            "infra/conf: Failed to build mKCP config. > infra/conf: MTU must be at least 21"
                .to_string(),
        );
    }
    let tti = k.tti.unwrap_or(50);
    if !(10..=1000).contains(&tti) {
        return Err(
            "infra/conf: Failed to build mKCP config. > infra/conf: TTI must be between 10 and 1000"
                .to_string(),
        );
    }
    let cwnd = k.cwnd_multiplier.unwrap_or(1);
    if cwnd < 1 {
        return Err(
            "infra/conf: Failed to build mKCP config. > infra/conf: CwndMultiplier must be at least 1"
                .to_string(),
        );
    }
    let window = k.max_sending_window.unwrap_or(2 * 1024 * 1024);
    if window / mtu == 0 {
        return Err(format!(
            "infra/conf: Failed to build mKCP config. > infra/conf: MaxSendingWindow must be at least {mtu}"
        ));
    }
    Ok(())
}

/// 官方 `SplitHTTPConfig.Build` 的校验（含 `downloadSettings` 递归构建）。
/// `pfx` 是外层前缀：顶层为空，`downloadSettings` 内部为
/// `infra/conf: Failed to build "downloadSettings". > `（批次 360）。
pub(crate) fn check_xhttp_download_settings(ss: &config::StreamSettings) -> Result<(), String> {
    let Some(xs) = ss.xhttp_settings.as_ref() else {
        return Ok(());
    };
    xhttp_build_check(xs, "")
}

/// `xhttpSettings.extra`（官方按 `SplitHTTPConfig` 自身二次反序列化）的字段级校验。
/// 顶层由 `jsonspan` 处理；`downloadSettings` 内层的 `extra` 走这里（批次 360）。
pub(crate) fn xhttp_extra_fields_check(
    extra: &serde_json::Value,
    ex_head: &str,
) -> Result<(), String> {
    let Some(map) = extra.as_object() else {
        return Ok(());
    };
    let kind_of = |v: &serde_json::Value| match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    };
    let int_ok = |v: &serde_json::Value| match v {
        serde_json::Value::Number(n) => n.as_i64().is_some() || n.as_u64().is_some(),
        _ => false,
    };
    let range_ok = |v: &serde_json::Value| match v {
        serde_json::Value::Number(n) => n.as_i64().is_some() || n.as_u64().is_some(),
        serde_json::Value::String(s) => {
            let parts: Vec<&str> = s.split('-').collect();
            parts.len() == 2
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        }
        _ => false,
    };
    let typed: &[(&str, &str, &str)] = &[
        ("noGRPCHeader", "bool", "bool"),
        ("noSSEHeader", "bool", "bool"),
        ("xPaddingObfsMode", "bool", "bool"),
        ("xPaddingPlacement", "string", "string"),
        ("xPaddingMethod", "string", "string"),
        ("xPaddingKey", "string", "string"),
        ("xPaddingHeader", "string", "string"),
        ("seqPlacement", "string", "string"),
        ("uplinkDataPlacement", "string", "string"),
        ("serverMaxHeaderBytes", "int32", "int32"),
        ("scMaxBufferedPosts", "int64", "int64"),
        ("xmux", "object", "conf.XmuxConfig"),
        ("downloadSettings", "object", "conf.StreamConfig"),
    ];
    let ranges: &[&str] = &[
        "xPaddingBytes",
        "scMaxEachPostBytes",
        "scMinPostsIntervalMs",
        "scStreamUpServerSecs",
        "uplinkChunkSize",
    ];
    for (key, value) in map {
        if value.is_null() {
            continue;
        }
        if let Some(name) = ranges.iter().find(|n| n.eq_ignore_ascii_case(key)) {
            if !range_ok(value) {
                return Err(format!(
                    "{ex_head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                ));
            }
            let _ = name;
            continue;
        }
        let Some((_, want, ty)) = typed.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(key)) else {
            continue;
        };
        let ok = match *want {
            "bool" => value.is_boolean(),
            "string" => value.is_string(),
            "int32" | "int64" => int_ok(value),
            "object" => value.is_object(),
            _ => true,
        };
        if !ok {
            return Err(format!(
                "{ex_head}json: cannot unmarshal {} into Go struct field SplitHTTPConfig.{key} of type {ty}",
                kind_of(value)
            ));
        }
    }
    Ok(())
}

pub(crate) fn xhttp_build_check(xs: &config::XhttpSettings, pfx: &str) -> Result<(), String> {
    // 官方 `SplitHTTPConfig.Build` 第一条：`extra` 按自身结构体反序列化。
    if let Some(extra) = xs.extra.as_ref() {
        if !matches!(extra, serde_json::Value::Object(_)) {
            let kind = match extra {
                serde_json::Value::Null => "null",
                serde_json::Value::Bool(_) => "bool",
                serde_json::Value::Number(_) => "number",
                serde_json::Value::String(_) => "string",
                serde_json::Value::Array(_) => "array",
                serde_json::Value::Object(_) => "object",
            };
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Failed to unmarshal \"extra\". > json: cannot unmarshal {kind} into Go value of type conf.SplitHTTPConfig"
            ));
        }
    }
    if let Some(extra) = xs.extra.as_ref().filter(|v| v.is_object()) {
        xhttp_extra_fields_check(extra, &format!("{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Failed to unmarshal \"extra\". > "))?;
    }
    // 官方 `SplitHTTPConfig.Build` 的校验顺序：先 `mode`，再 `stream-one + downloadSettings`。
    let mode_check = xs.mode.clone().unwrap_or_default();
    if !(mode_check.is_empty()
        || matches!(
            mode_check.as_str(),
            "auto" | "packet-up" | "stream-up" | "stream-one"
        ))
    {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported mode: {mode_check}"
        ));
    }
    // 官方顺序：extra → mode → headers(host) → xPaddingBytes → padding key/header/placement。
    if let Some(r) = xs.x_padding_bytes.as_ref() {
        if (r.from, r.to) != (0, 0) && (r.from <= 0 || r.to <= 0) {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: xPaddingBytes cannot be disabled"
            ));
        }
    }
    // 官方 `SplitHTTPConfig.Build` 的枚举校验顺序：padding placement → padding method
    // → uplinkDataPlacement → uplinkHTTPMethod → sessionIDPlacement → seqPlacement → downloadSettings。
    let pad_place = xs.x_padding_placement.as_deref().unwrap_or("");
    let pad_place = if pad_place.is_empty() {
        "queryInHeader"
    } else {
        pad_place
    };
    if !matches!(pad_place, "cookie" | "header" | "query" | "queryInHeader") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported padding placement: {pad_place}"
        ));
    }
    let pad_method = xs.x_padding_method.as_deref().unwrap_or("");
    let pad_method = if pad_method.is_empty() {
        "repeat-x"
    } else {
        pad_method
    };
    if !matches!(pad_method, "repeat-x" | "tokenish") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported padding method: {pad_method}"
        ));
    }
    let uplink = xs.uplink_data_placement.as_deref().unwrap_or("");
    let uplink = if uplink.is_empty() { "auto" } else { uplink };
    match uplink {
        "auto" | "body" => {}
        "cookie" | "header" if mode_check == "packet-up" => {}
        "cookie" | "header" => {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: UplinkDataPlacement can be {uplink} only in packet-up mode"
            ));
        }
        _ => {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported uplink data placement: {uplink}"
            ));
        }
    }
    let method = xs.uplink_http_method.as_deref().unwrap_or("");
    let method = if method.is_empty() {
        "POST".to_string()
    } else {
        method.to_uppercase()
    };
    if method == "GET" && mode_check != "packet-up" {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: uplinkHTTPMethod can be GET only in packet-up mode"
        ));
    }
    let sess = xs.session_placement.as_deref().unwrap_or("");
    let sess = if sess.is_empty() { "path" } else { sess };
    if !matches!(sess, "path" | "cookie" | "header" | "query") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported session placement: {sess}"
        ));
    }
    let seq = xs.seq_placement.as_deref().unwrap_or("");
    let seq = if seq.is_empty() { "path" } else { seq };
    if !matches!(seq, "path" | "cookie" | "header" | "query") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported seq placement: {seq}"
        ));
    }
    // 官方顺序：serverMaxHeaderBytes 负数 → xmux 冲突 → downloadSettings（批次 332）
    if xs.server_max_header_bytes < 0 {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: invalid negative value of maxHeaderBytes"
        ));
    }
    // 官方 `SplitHTTPConfig.Build`：`scMaxEachPostBytes` 的 From/To 任一为负，或
    // To > 0 且 From <= 0 时报 must be greater than 0。
    if let Some(r) = xs.sc_max_each_post_bytes.as_ref() {
        if r.from < 0 || r.to < 0 || (r.to > 0 && r.from <= 0) {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: `scMaxEachPostBytes` must be greater than 0"
            ));
        }
    }
    if let Some(xm) = xs.xmux.as_ref() {
        let to = |r: Option<config::XmuxIntRange>| r.map(|v| v.to).unwrap_or(0);
        if to(xm.max_connections) > 0 && to(xm.max_concurrency) > 0 {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: maxConnections cannot be specified together with maxConcurrency"
            ));
        }
    }
    let Some(ds) = xs.download_settings.as_deref() else {
        return Ok(());
    };
    // 官方在 `mode` 归一（空 → `auto`）之后才判 `stream-one`，因此只有字面量
    // `stream-one` 会被拒绝；`auto` + REALITY 也允许带 `downloadSettings`（批次 360 实测）。
    if mode_check == "stream-one" {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Can not use \"downloadSettings\" in \"stream-one\" mode."
        ));
    }
    // 官方把 `downloadSettings` 当成一份完整 `StreamConfig` 递归 Build：
    // 先 network/security/tls 等，再嵌套传输自己的 `xhttpSettings`（含更深的 downloadSettings）。
    // 官方外层 `StreamConfig.Build` 还会把内层结果包上 `Failed to build XHTTP config.`。
    let ds_prefix =
        format!("{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\".");
    let ds_dot = format!("{ds_prefix} > ");
    // 内层 `TransportProtocol.Build`：未知传输先于 security 报错。
    if let Some(net) = ds.network.as_deref() {
        let lv = net.to_ascii_lowercase();
        if !matches!(
            lv.as_str(),
            "" | "raw"
                | "tcp"
                | "xhttp"
                | "splithttp"
                | "kcp"
                | "mkcp"
                | "grpc"
                | "ws"
                | "websocket"
                | "httpupgrade"
                | "hysteria"
                | "masque"
                | "xdrive"
                | "http"
                | "h2"
                | "quic"
        ) {
            return Err(format!(
                "{ds_dot}infra/conf: Config: unknown transport protocol: {lv}"
            ));
        }
    }
    check_stream("downloadSettings", &ds_prefix, ds)?;
    if let Some(inner) = ds.xhttp_settings.as_ref() {
        xhttp_build_check(inner, &ds_dot)?;
    }
    Ok(())
}

pub(crate) fn xhttp_cfg_from(s: Option<&config::XhttpSettings>) -> xhttp::XhttpConfig {
    let d = config::XhttpSettings::default();
    let outer = s.unwrap_or(&d);
    // 官方 `extra` 语义（批次 268 抓包 D）：`extra` 非空即把它当成整份配置，
    // 外层只有 `host` / `path` / `mode` 覆盖进去（外层没给就清空），
    // 其余字段（`headers`、`xPadding*`、`sc*` 等）一律取 `extra` 的值。
    let merged: config::XhttpSettings;
    let s = match &outer.extra {
        Some(serde_json::Value::Object(m)) => {
            let mut m = m.clone();
            m.remove("extra");
            for (key, val) in [
                ("host", outer.host.clone()),
                ("path", outer.path.clone()),
                ("mode", outer.mode.clone()),
            ] {
                match val {
                    Some(v) => {
                        m.insert(key.to_string(), serde_json::Value::String(v));
                    }
                    None => {
                        m.remove(key);
                    }
                }
            }
            match serde_json::from_value::<config::XhttpSettings>(serde_json::Value::Object(m)) {
                Ok(v) => {
                    merged = v;
                    &merged
                }
                Err(e) => {
                    println!("Failed to start: Failed to build XHTTP config. > Failed to unmarshal \"extra\". > {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(_) => {
            println!("Failed to start: Failed to build XHTTP config. > Failed to unmarshal \"extra\". > json: cannot unmarshal non-object into Go value of type conf.SplitHTTPConfig");
            std::process::exit(1);
        }
        None => outer,
    };
    // 官方 hub.go:559-565：h2Params 必须能反序列化为 `http.HTTP2Config`（JSON 对象），
    // 非对象按 `failed to parse HTTP2Config` 拒绝启动；字段级类型错误在 serde 解析期即报错。
    if let Some(v) = &s.h2_params {
        if !v.is_object() {
            eprintln!(
                "Failed to start: failed to parse HTTP2Config: json: cannot unmarshal non-object into Go value of type http.HTTP2Config"
            );
            std::process::exit(1);
        }
        // 官方 `hub.go:559-565` 用 `encoding/json` 反序列化 `http.HTTP2Config`：
        // 未知键静默忽略，但已识别字段类型不符会拒绝启动。
        // 实测官方 26.11.9 只识别 `maxConcurrentStreams`（int），故只校验该字段。
        if let Some(mcs) = v.get("maxConcurrentStreams") {
            let ok = mcs.is_i64() || mcs.is_u64();
            if !ok {
                eprintln!(
                    "Failed to start: failed to parse HTTP2Config: json: cannot unmarshal {} into Go struct field HTTP2Config.maxConcurrentStreams of type int",
                    json_kind_name(mcs)
                );
                std::process::exit(1);
            }
        }
    }
    let pad = s
        .x_padding_bytes
        .unwrap_or(config::RangeConfig { from: 0, to: 0 });
    xhttp::XhttpConfig {
        path: s.path.clone().unwrap_or_else(|| "/".to_string()),
        host: s.host.clone(),
        mode: s.mode.clone().unwrap_or_default(),
        http_version: s.http_version.clone().unwrap_or_default(),
        session_placement: s.session_placement.clone().unwrap_or_default(),
        session_key: s.session_key.clone().unwrap_or_default(),
        seq_placement: s.seq_placement.clone().unwrap_or_default(),
        seq_key: s.seq_key.clone().unwrap_or_default(),
        x_padding_from: pad.from,
        x_padding_to: pad.to,
        x_padding_placement: s.x_padding_placement.clone().unwrap_or_default(),
        x_padding_key: s.x_padding_key.clone().unwrap_or_default(),
        x_padding_header: s.x_padding_header.clone().unwrap_or_default(),
        x_padding_method: s.x_padding_method.clone().unwrap_or_default(),
        x_padding_obfs: s.x_padding_obfs_mode.unwrap_or(false),
        uplink_placement: s.uplink_data_placement.clone().unwrap_or_default(),
        uplink_key: s.uplink_data_key.clone().unwrap_or_default(),
        uplink_method: s.uplink_http_method.clone().unwrap_or_default(),
        uplink_chunk_from: s.uplink_chunk_size.as_ref().map(|r| r.from).unwrap_or(0),
        uplink_chunk_to: s.uplink_chunk_size.as_ref().map(|r| r.to).unwrap_or(0),
        extra_headers: s
            .headers
            .as_ref()
            .map(|h| h.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default(),
        no_grpc_header: s.no_grpc_header,
        no_sse_header: s.no_sse_header,
        max_post_from: s
            .sc_max_each_post_bytes
            .as_ref()
            .map(|r| r.from)
            .unwrap_or(0),
        max_post_to: s.sc_max_each_post_bytes.as_ref().map(|r| r.to).unwrap_or(0),
        min_interval_from: s
            .sc_min_posts_interval_ms
            .as_ref()
            .map(|r| r.from)
            .unwrap_or(0),
        min_interval_to: s
            .sc_min_posts_interval_ms
            .as_ref()
            .map(|r| r.to)
            .unwrap_or(0),
        server_max_header_bytes: s.server_max_header_bytes.max(0) as usize,
        max_buffered_posts: s.sc_max_buffered_posts.max(0) as usize,
        stream_up_secs_from: s
            .sc_stream_up_server_secs
            .as_ref()
            .map(|r| r.from)
            .unwrap_or(0),
        stream_up_secs_to: s
            .sc_stream_up_server_secs
            .as_ref()
            .map(|r| r.to)
            .unwrap_or(0),
        peer: None,
        h2_params: s.h2_params.clone(),
        download: match s.download_settings.as_deref() {
            // 官方 `DownloadSettings` 是一份完整 `StreamSettings`：其 `xhttpSettings`
            // 供下载方向（GET）使用；`network` 必须是 xhttp（空视为默认 xhttp）。
            Some(ds)
                if ds.network.clone().unwrap_or_default() == "xhttp"
                    || ds.network.clone().unwrap_or_default().is_empty() =>
            {
                let mut dl = xhttp_cfg_from_plain(ds.xhttp_settings.as_ref());
                if dl.host.as_deref().map(|h| h.is_empty()).unwrap_or(true) {
                    dl.host = s.host.clone();
                }
                // 官方 `internet.StreamConfig.Address/Port`：下载流可以指向自己的
                // 地址（`dest2`）；两个都给了才生效，否则沿用主 server。
                if let (Some(a), Some(p)) = (ds.address.clone(), ds.port) {
                    if !a.is_empty() {
                        dl.peer = Some(format!("{a}:{p}"));
                    }
                }
                Some(Box::new(dl))
            }
            _ => None,
        },
    }
}

/// `xhttp_cfg_from` 的「不带 downloadSettings」版本：`downloadSettings` 只允许一层，
/// 内层再出现时按官方行为忽略（避免自引用）。
pub(crate) fn xhttp_cfg_from_plain(s: Option<&config::XhttpSettings>) -> xhttp::XhttpConfig {
    let mut cfg = xhttp_cfg_from(s);
    cfg.download = None;
    cfg
}

/// `encoding/json` 报错里对 JSON 值类型的称呼，用于与官方 `cannot unmarshal <kind>` 对齐。
fn json_kind_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn warp_b64_decode_empty_and_hello() {
        assert_eq!(warp_b64_decode(""), Some(Vec::new()));
        // "Hello" 的标准 base64 去掉填充 = SGVsbG8。
        assert_eq!(warp_b64_decode("SGVsbG8"), Some(b"Hello".to_vec()));
        assert_eq!(warp_b64_decode("AA=="), Some(vec![0u8]));
        assert_eq!(warp_b64_decode("TQ=="), Some(vec![77u8])); // 'M'
    }

    #[test]
    fn warp_b64_decode_ignores_whitespace() {
        assert_eq!(warp_b64_decode("SG Vs\nbG8\t"), Some(b"Hello".to_vec()));
    }

    #[test]
    fn warp_b64_decode_illegal_and_padding_stop() {
        assert_eq!(warp_b64_decode("SGV!bG8"), None);
        // 遇 '=' 立即停止，其后内容忽略。
        assert_eq!(warp_b64_decode("SGVsbG8=garbage"), Some(b"Hello".to_vec()));
    }

    #[test]
    fn warp_b64_illegal_empty_and_valid() {
        assert_eq!(warp_b64_illegal(""), Some(0));
        assert_eq!(warp_b64_illegal("SGVsbG8="), None); // 长度 8，4 的倍数
        assert_eq!(warp_b64_illegal("ABCD"), None);
        // `A===` 在 Go 里第二个字符就是裸 `=`，报 1。
        assert_eq!(warp_b64_illegal("A==="), Some(1));
    }

    #[test]
    fn warp_b64_illegal_reports_index() {
        assert_eq!(warp_b64_illegal("SGV!bG8"), Some(3));
        // 字符检查优先于长度检查："ab!" 长度 3 非 4 倍数，但先报非法下标 2。
        assert_eq!(warp_b64_illegal("ab!"), Some(2));
    }

    #[test]
    fn warp_b64_illegal_whitespace_and_length() {
        // 与 decode 不同：illegal 把空白也视为非法字符。
        assert_eq!(warp_b64_illegal("SGV bG8"), Some(3));
        // 没有非法字符时位置由 Go 的四元组决定：7 字符落在第二个四元组起点 4。
        assert_eq!(warp_b64_illegal("SGVsbG8"), Some(4));
        assert_eq!(warp_b64_illegal("ABC"), Some(0));
        // 21 个合法字符：最后一个四元组只剩 1 个字符，报 20。
        assert_eq!(warp_b64_illegal(&"9".repeat(21)), Some(20));
    }

    #[test]
    fn warp_b64_pos_first_illegal_and_last_valid() {
        assert_eq!(warp_b64_pos("SGV!bG8"), 3);
        assert_eq!(warp_b64_pos("ab!"), 2);
        // 全合法时返回最后一个下标（不检查长度倍数）。
        assert_eq!(warp_b64_pos("SGVsbG8="), 7);
        assert_eq!(warp_b64_pos("ABC"), 2);
        assert_eq!(warp_b64_pos(""), 0);
    }

    #[test]
    fn warp_pem_body_single_and_multiline() {
        let pem = "-----BEGIN PRIVATE KEY-----\nSGVsbG8=\n-----END PRIVATE KEY-----\n";
        assert_eq!(warp_pem_body(pem), "SGVsbG8=");

        let multi = "-----BEGIN X-----\nAAAA\nBBBB\n-----END X-----\n";
        assert_eq!(warp_pem_body(multi), "AAAABBBB");
    }

    #[test]
    fn warp_pem_body_skips_headers_blank_and_trims() {
        let pem = "-----BEGIN X-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,abc\n\n  AAAA  \n-----END X-----\n";
        assert_eq!(warp_pem_body(pem), "AAAA");
    }

    #[test]
    fn warp_pem_body_no_begin_and_stops_at_end() {
        assert_eq!(warp_pem_body("SGVsbG8=\n"), "");
        let pem = "-----BEGIN X-----\nAAAA\n-----END X-----\nBBBB\n";
        assert_eq!(warp_pem_body(pem), "AAAA");
    }

    #[test]
    fn json_kind_name_all_variants() {
        assert_eq!(json_kind_name(&json!(null)), "null");
        assert_eq!(json_kind_name(&json!(true)), "bool");
        assert_eq!(json_kind_name(&json!(1)), "number");
        assert_eq!(json_kind_name(&json!("s")), "string");
        assert_eq!(json_kind_name(&json!([1, 2])), "array");
        assert_eq!(json_kind_name(&json!({"a": 1})), "object");
    }

    fn kcp_ss(kcp: Option<config::KcpSettings>) -> config::StreamSettings {
        config::StreamSettings {
            kcp_settings: kcp,
            ..Default::default()
        }
    }

    fn kcp_cfg(
        mtu: Option<u32>,
        tti: Option<u32>,
        cwnd: Option<u32>,
        window: Option<u32>,
    ) -> config::KcpSettings {
        config::KcpSettings {
            mtu,
            tti,
            cwnd_multiplier: cwnd,
            max_sending_window: window,
            ..Default::default()
        }
    }

    #[test]
    fn check_kcp_none_settings_ok() {
        assert!(check_kcp_build(&kcp_ss(None)).is_ok());
    }

    #[test]
    fn check_kcp_defaults_valid() {
        // 全缺省：mtu=1350、tti=50、cwnd=1、window=2MiB，均合法。
        assert!(check_kcp_build(&kcp_ss(Some(config::KcpSettings::default()))).is_ok());
    }

    #[test]
    fn check_kcp_mtu_min_boundary() {
        let err = check_kcp_build(&kcp_ss(Some(kcp_cfg(Some(20), None, None, None)))).unwrap_err();
        assert!(err.contains("MTU must be at least 21"), "{err}");
        // 边界 21 合法。
        assert!(check_kcp_build(&kcp_ss(Some(kcp_cfg(Some(21), None, None, None)))).is_ok());
    }

    #[test]
    fn check_kcp_tti_range() {
        for bad in [9u32, 1001] {
            let err =
                check_kcp_build(&kcp_ss(Some(kcp_cfg(None, Some(bad), None, None)))).unwrap_err();
            assert!(err.contains("TTI must be between 10 and 1000"), "{err}");
        }
        assert!(check_kcp_build(&kcp_ss(Some(kcp_cfg(None, Some(10), None, None)))).is_ok());
        assert!(check_kcp_build(&kcp_ss(Some(kcp_cfg(None, Some(1000), None, None)))).is_ok());
    }

    #[test]
    fn check_kcp_cwnd_min_one() {
        let err = check_kcp_build(&kcp_ss(Some(kcp_cfg(None, None, Some(0), None)))).unwrap_err();
        assert!(err.contains("CwndMultiplier must be at least 1"), "{err}");
        assert!(check_kcp_build(&kcp_ss(Some(kcp_cfg(None, None, Some(1), None)))).is_ok());
    }

    #[test]
    fn check_kcp_window_requires_at_least_mtu() {
        // window=100 < mtu=1350，整数除法为 0，报错并回显 mtu。
        let err = check_kcp_build(&kcp_ss(Some(kcp_cfg(None, None, None, Some(100))))).unwrap_err();
        assert!(
            err.contains("MaxSendingWindow must be at least 1350"),
            "{err}"
        );
        // window=mtu=1350 时商为 1，合法。
        assert!(check_kcp_build(&kcp_ss(Some(kcp_cfg(None, None, None, Some(1350))))).is_ok());
    }

    #[test]
    fn check_kcp_all_custom_valid() {
        let cfg = kcp_cfg(Some(1400), Some(100), Some(2), Some(140_000));
        assert!(check_kcp_build(&kcp_ss(Some(cfg))).is_ok());
    }

    #[test]
    fn check_kcp_error_prefix_aligned() {
        let err = check_kcp_build(&kcp_ss(Some(kcp_cfg(Some(10), None, None, None)))).unwrap_err();
        assert!(
            err.starts_with("infra/conf: Failed to build mKCP config. > "),
            "{err}"
        );
    }

    fn xdrive_ss(x: Option<config::XdriveSettings>) -> config::StreamSettings {
        config::StreamSettings {
            xdrive_settings: x,
            ..Default::default()
        }
    }

    fn xdrive_cfg(
        service: Option<&str>,
        secrets: Vec<&str>,
        folder: Option<&str>,
        s3: Option<serde_json::Value>,
        template: Option<serde_json::Value>,
    ) -> config::XdriveSettings {
        config::XdriveSettings {
            service: service.map(str::to_string),
            secrets: secrets.into_iter().map(str::to_string).collect(),
            remote_folder: folder.map(str::to_string),
            s3,
            template,
            ..Default::default()
        }
    }

    fn s3_json(endpoint: &str, bucket: &str) -> serde_json::Value {
        json!({"endpoint": endpoint, "bucket": bucket})
    }

    #[test]
    fn check_xdrive_none_settings_ok() {
        assert!(check_xdrive_build(&xdrive_ss(None)).is_ok());
    }

    #[test]
    fn check_xdrive_google_drive_legacy_alias() {
        // legacy 写法归一成 google-drive 后按「需要 3 个 secret」校验，而不是报未知 service。
        let legacy = xdrive_cfg(Some("Google Drive"), vec![], None, None, None);
        let err = check_xdrive_build(&xdrive_ss(Some(legacy))).unwrap_err();
        assert!(err.contains("Google Drive needs 3 secrets"), "{err}");
        assert!(!err.contains("unknown \"service\""), "{err}");
        // 补齐三个 secret 后通过（与 google-drive 完全一致）。
        let ok = xdrive_cfg(Some("Google Drive"), vec!["a", "b", "c"], None, None, None);
        assert!(check_xdrive_build(&xdrive_ss(Some(ok))).is_ok());
    }

    #[test]
    fn check_xdrive_local_service_ok() {
        let local = xdrive_cfg(Some("local"), vec![], None, None, None);
        assert!(check_xdrive_build(&xdrive_ss(Some(local))).is_ok());
    }

    #[test]
    fn check_xdrive_unknown_and_empty_service() {
        let dropbox = xdrive_cfg(Some("dropbox"), vec![], None, None, None);
        let err = check_xdrive_build(&xdrive_ss(Some(dropbox))).unwrap_err();
        assert!(
            err.starts_with("infra/conf: Failed to build XDRIVE config. > "),
            "{err}"
        );
        assert!(err.contains("unknown \"service\": \"dropbox\""), "{err}");
        let empty = xdrive_cfg(None, vec![], None, None, None);
        let err2 = check_xdrive_build(&xdrive_ss(Some(empty))).unwrap_err();
        assert!(err2.contains("unknown \"service\": \"\""), "{err2}");
    }

    #[test]
    fn check_xdrive_google_drive_requires_three_secrets() {
        let two = xdrive_cfg(Some("google-drive"), vec!["id", "sec"], None, None, None);
        let err = check_xdrive_build(&xdrive_ss(Some(two))).unwrap_err();
        assert!(err.contains("needs 3 secrets"), "{err}");
        let three = xdrive_cfg(
            Some("google-drive"),
            vec!["id", "sec", "tok"],
            None,
            None,
            None,
        );
        assert!(check_xdrive_build(&xdrive_ss(Some(three))).is_ok());
    }

    #[test]
    fn check_xdrive_template_requires_object() {
        let missing = xdrive_cfg(Some("template"), vec![], None, None, None);
        let err = check_xdrive_build(&xdrive_ss(Some(missing))).unwrap_err();
        assert!(err.contains("needs a \"template\" object"), "{err}");
        let ok = xdrive_cfg(
            Some("template"),
            vec![],
            None,
            None,
            Some(json!({"name": "t"})),
        );
        assert!(check_xdrive_build(&xdrive_ss(Some(ok))).is_ok());
    }

    #[test]
    fn check_xdrive_s3_requires_object() {
        let missing = xdrive_cfg(Some("s3"), vec!["ak", "sk"], None, None, None);
        let err = check_xdrive_build(&xdrive_ss(Some(missing))).unwrap_err();
        assert!(err.contains("needs an \"s3\" object"), "{err}");
    }

    #[test]
    fn check_xdrive_s3_endpoint_validation() {
        for bad in [
            "ftp://s3.example.com",
            "https://user@host",
            "https://host?x=1",
            "https://host#frag",
        ] {
            let cfg = xdrive_cfg(
                Some("s3"),
                vec!["ak", "sk"],
                Some("prefix"),
                Some(s3_json(bad, "b")),
                None,
            );
            let err = check_xdrive_build(&xdrive_ss(Some(cfg))).unwrap_err();
            assert!(
                err.contains("S3 endpoint must be an http(s) URL"),
                "{bad} -> {err}"
            );
        }
        let ok = xdrive_cfg(
            Some("s3"),
            vec!["ak", "sk"],
            Some("prefix"),
            Some(s3_json("https://s3.example.com", "b")),
            None,
        );
        assert!(check_xdrive_build(&xdrive_ss(Some(ok))).is_ok());
    }

    #[test]
    fn check_xdrive_s3_bucket_validation() {
        for bad in ["", "a/b"] {
            let cfg = xdrive_cfg(
                Some("s3"),
                vec!["ak", "sk"],
                Some("prefix"),
                Some(s3_json("https://s3.example.com", bad)),
                None,
            );
            let err = check_xdrive_build(&xdrive_ss(Some(cfg))).unwrap_err();
            assert!(err.contains("S3 needs a bucket name"), "{bad:?} -> {err}");
        }
        let ok = xdrive_cfg(
            Some("s3"),
            vec!["ak", "sk"],
            Some("prefix"),
            Some(s3_json("https://s3.example.com", "my-bucket")),
            None,
        );
        assert!(check_xdrive_build(&xdrive_ss(Some(ok))).is_ok());
    }

    #[test]
    fn check_xdrive_s3_folder_validation() {
        for bad in ["", "/abs", "a//b", ".", "a/../b"] {
            let cfg = xdrive_cfg(
                Some("s3"),
                vec!["ak", "sk"],
                Some(bad),
                Some(s3_json("https://s3.example.com", "b")),
                None,
            );
            let err = check_xdrive_build(&xdrive_ss(Some(cfg))).unwrap_err();
            assert!(err.contains("S3 remoteFolder must be"), "{bad:?} -> {err}");
        }
        // folder 缺省（None）等同空串。
        let none_folder = xdrive_cfg(
            Some("s3"),
            vec!["ak", "sk"],
            None,
            Some(s3_json("https://s3.example.com", "b")),
            None,
        );
        assert!(check_xdrive_build(&xdrive_ss(Some(none_folder)))
            .unwrap_err()
            .contains("S3 remoteFolder must be"));
        let ok = xdrive_cfg(
            Some("s3"),
            vec!["ak", "sk"],
            Some("data/prefix"),
            Some(s3_json("https://s3.example.com", "b")),
            None,
        );
        assert!(check_xdrive_build(&xdrive_ss(Some(ok))).is_ok());
    }

    #[test]
    fn check_xdrive_s3_secrets_min_two_and_full_valid() {
        let one = xdrive_cfg(
            Some("s3"),
            vec!["only"],
            Some("prefix"),
            Some(s3_json("https://s3.example.com", "b")),
            None,
        );
        let err = check_xdrive_build(&xdrive_ss(Some(one))).unwrap_err();
        assert!(err.contains("S3 needs AccessKeyID"), "{err}");
        let full = xdrive_cfg(
            Some("s3"),
            vec!["ak", "sk", "token"],
            Some("data/prefix"),
            Some(s3_json("https://s3.example.com", "my-bucket")),
            None,
        );
        assert!(check_xdrive_build(&xdrive_ss(Some(full))).is_ok());
    }

    fn xextra_ok(v: &serde_json::Value) -> bool {
        xhttp_extra_fields_check(v, "").is_ok()
    }

    fn xextra_err(v: &serde_json::Value) -> String {
        xhttp_extra_fields_check(v, "").unwrap_err()
    }

    #[test]
    fn xhttp_extra_non_object_and_empty_ok() {
        assert!(xextra_ok(&json!(null)));
        assert!(xextra_ok(&json!([1, 2])));
        assert!(xextra_ok(&json!("s")));
        assert!(xextra_ok(&json!(42)));
        assert!(xextra_ok(&json!({})));
    }

    #[test]
    fn xhttp_extra_null_values_skipped() {
        assert!(xextra_ok(&json!({
            "noGRPCHeader": null,
            "xPaddingBytes": null,
            "xmux": null
        })));
    }

    #[test]
    fn xhttp_extra_bool_fields() {
        assert!(xextra_ok(&json!({
            "noGRPCHeader": true,
            "noSSEHeader": false,
            "xPaddingObfsMode": true
        })));
        assert!(xextra_ok(&json!({"NOGRPCHEADER": true}))); // 键名大小写不敏感
        let err = xextra_err(&json!({"noGRPCHeader": "yes"}));
        assert!(
            err.contains(
                "cannot unmarshal string into Go struct field SplitHTTPConfig.noGRPCHeader of type bool"
            ),
            "{err}"
        );
        let err2 = xextra_err(&json!({"noSSEHeader": [1]}));
        assert!(
            err2.contains(
                "cannot unmarshal array into Go struct field SplitHTTPConfig.noSSEHeader of type bool"
            ),
            "{err2}"
        );
    }

    #[test]
    fn xhttp_extra_string_fields() {
        assert!(xextra_ok(&json!({
            "xPaddingPlacement": "random",
            "seqPlacement": "x",
            "xPaddingKey": "k"
        })));
        let err = xextra_err(&json!({"xPaddingMethod": 123}));
        assert!(
            err.contains(
                "cannot unmarshal number into Go struct field SplitHTTPConfig.xPaddingMethod of type string"
            ),
            "{err}"
        );
    }

    #[test]
    fn xhttp_extra_int_fields() {
        assert!(xextra_ok(&json!({"serverMaxHeaderBytes": 1024})));
        assert!(xextra_ok(&json!({"scMaxBufferedPosts": 100})));
        assert!(xextra_ok(&json!({"serverMaxHeaderBytes": -1}))); // 负整数仍算 int
        let err = xextra_err(&json!({"serverMaxHeaderBytes": "1024"}));
        assert!(err.contains("of type int32"), "{err}");
        let err2 = xextra_err(&json!({"scMaxBufferedPosts": 1.5}));
        assert!(err2.contains("of type int64"), "{err2}");
    }

    #[test]
    fn xhttp_extra_object_fields() {
        assert!(xextra_ok(
            &json!({"xmux": {"a": 1}, "downloadSettings": {}})
        ));
        let err = xextra_err(&json!({"xmux": [1]}));
        assert!(err.contains("of type conf.XmuxConfig"), "{err}");
        let err2 = xextra_err(&json!({"downloadSettings": "x"}));
        assert!(err2.contains("of type conf.StreamConfig"), "{err2}");
    }

    #[test]
    fn xhttp_extra_range_fields_valid() {
        assert!(xextra_ok(&json!({"xPaddingBytes": 100})));
        assert!(xextra_ok(&json!({"scMaxEachPostBytes": "100-200"})));
        assert!(xextra_ok(&json!({"uplinkChunkSize": "1-2"})));
        assert!(xextra_ok(&json!({"XPADDINGBYTES": "1-2"}))); // 大小写不敏感
    }

    #[test]
    fn xhttp_extra_range_fields_invalid() {
        let bad = [
            json!({"xPaddingBytes": "abc"}),
            json!({"scMinPostsIntervalMs": "1-2-3"}),
            json!({"scStreamUpServerSecs": "-"}),
            json!({"uplinkChunkSize": "1-"}),
            json!({"xPaddingBytes": 1.5}),
            json!({"xPaddingBytes": "-5-10"}),
        ];
        for v in &bad {
            let err = xextra_err(v);
            assert!(
                err.contains(
                    "Invalid integer range, expected either string of form \"1-2\" or plain integer."
                ),
                "{v} -> {err}"
            );
        }
    }

    #[test]
    fn xhttp_extra_unknown_keys_skipped() {
        assert!(xextra_ok(
            &json!({"unknownField": 123, "another": "x", "weird": [1, 2]})
        ));
    }

    #[test]
    fn xhttp_extra_head_prefix_and_kind() {
        let err = xhttp_extra_fields_check(&json!({"noGRPCHeader": [1]}), "PREFIX > ").unwrap_err();
        assert!(
            err.starts_with(
                "PREFIX > json: cannot unmarshal array into Go struct field SplitHTTPConfig.noGRPCHeader of type bool"
            ),
            "{err}"
        );
        let err2 = xextra_err(&json!({"noSSEHeader": {"a": 1}}));
        assert!(
            err2.contains(
                "cannot unmarshal object into Go struct field SplitHTTPConfig.noSSEHeader of type bool"
            ),
            "{err2}"
        );
    }

    fn xd_out(protocol: &str, mux: Option<serde_json::Value>) -> config::Outbound {
        config::Outbound {
            protocol: protocol.to_string(),
            mux,
            ..Default::default()
        }
    }

    fn xd_st(vnext: Option<Vec<config::VNext>>, encryption: Option<&str>) -> config::OutSettings {
        config::OutSettings {
            vnext,
            encryption: encryption.map(str::to_string),
            ..Default::default()
        }
    }

    fn xd_mux(enabled: bool, concurrency: Option<i32>) -> serde_json::Value {
        serde_json::json!({"enabled": enabled, "concurrency": concurrency})
    }

    fn xd_vnext(enc: Option<&str>) -> config::VNext {
        config::VNext {
            address: None,
            port: 0,
            users: vec![config::User {
                encryption: enc.map(str::to_string),
                ..Default::default()
            }],
        }
    }

    #[test]
    fn xdrive_transport_non_vless_rejected() {
        let o = xd_out("vmess", Some(xd_mux(true, Some(8))));
        let st = xd_st(Some(vec![xd_vnext(Some("enc"))]), None);
        let err = check_xdrive_transport_out(&o, &st).unwrap_err();
        assert!(err.contains("only be used by VLESS"), "{err}");
    }

    #[test]
    fn xdrive_transport_missing_encryption_rejected() {
        let o = xd_out("vless", Some(xd_mux(true, Some(8))));
        // 无 vnext、无 st.encryption → enc 为空。
        let st = xd_st(None, None);
        let err = check_xdrive_transport_out(&o, &st).unwrap_err();
        assert!(err.contains("needs VLESS \"encryption\""), "{err}");
    }

    #[test]
    fn xdrive_transport_none_encryption_rejected() {
        let o = xd_out("vless", Some(xd_mux(true, Some(8))));
        let st = xd_st(Some(vec![xd_vnext(Some("none"))]), None);
        let err = check_xdrive_transport_out(&o, &st).unwrap_err();
        assert!(err.contains("needs VLESS \"encryption\""), "{err}");
    }

    #[test]
    fn xdrive_transport_encryption_fallback_and_precedence() {
        let o = xd_out("vless", Some(xd_mux(true, Some(8))));
        // user encryption 为 None/空串时回退 st.encryption。
        let st_fallback = xd_st(Some(vec![xd_vnext(None)]), Some("mlkem-good"));
        assert!(check_xdrive_transport_out(&o, &st_fallback).is_ok());
        let st_empty = xd_st(Some(vec![xd_vnext(Some(""))]), Some("mlkem-good"));
        assert!(check_xdrive_transport_out(&o, &st_empty).is_ok());
        // user 显式 "none" 优先于 st 的合法值，仍被拒。
        let st_precedence = xd_st(Some(vec![xd_vnext(Some("none"))]), Some("mlkem-good"));
        let err = check_xdrive_transport_out(&o, &st_precedence).unwrap_err();
        assert!(err.contains("needs VLESS \"encryption\""), "{err}");
    }

    #[test]
    fn xdrive_transport_mux_not_required() {
        // 26.12.22：`settings.multiplex` 不再是 xdrive 的前置要求（官方自动补 128 内层连接的池），
        // 只拒绝 `xudpProxyUDP443:"skip"`。
        let st = xd_st(Some(vec![xd_vnext(Some("enc"))]), None);
        let o = xd_out("vless", None);
        assert!(check_xdrive_transport_out(&o, &st).is_ok());

        let mut skip = st.clone();
        skip.multiplex = Some(config::MultiplexCfg {
            xudp_proxy_udp_443: Some("skip".into()),
            ..Default::default()
        });
        let err = check_xdrive_transport_out(&o, &skip).unwrap_err();
        assert!(
            err.contains("does not support \"xudpProxyUDP443\":\"skip\""),
            "{err}"
        );
    }

    #[test]
    fn xdrive_transport_testpre_rejected() {
        // `testpre` 是 26.12.22 里 xdrive 的最后一个拒绝条件。
        let mut st = xd_st(Some(vec![xd_vnext(Some("enc"))]), None);
        st.testpre = Some(12345);
        let o = xd_out("vless", None);
        let err = check_xdrive_transport_out(&o, &st).unwrap_err();
        assert!(err.contains("doesn't support VLESS \"testpre\""), "{err}");

        // 正常 multiplex 池参数放行。
        let mut ok = xd_st(Some(vec![xd_vnext(Some("enc"))]), None);
        ok.multiplex = Some(config::MultiplexCfg {
            max_inner_conns: Some(8),
            ..Default::default()
        });
        assert!(check_xdrive_transport_out(&o, &ok).is_ok());
    }

    #[test]
    fn xdrive_transport_happy_path() {
        let o = xd_out("vless", Some(xd_mux(true, Some(8))));
        let st = xd_st(Some(vec![xd_vnext(Some("mlkem768x25519plus.abc"))]), None);
        assert!(check_xdrive_transport_out(&o, &st).is_ok());
    }

    fn xb_err(x: &config::XhttpSettings) -> String {
        xhttp_build_check(x, "").unwrap_err()
    }

    fn xb_range(to: i64) -> config::XmuxIntRange {
        config::XmuxIntRange { from: 0, to }
    }

    #[test]
    fn xhttp_build_default_ok() {
        // 全缺省：mode/padding/uplink/method/session/seq 均走默认值，无 downloadSettings。
        assert!(xhttp_build_check(&config::XhttpSettings::default(), "").is_ok());
    }

    #[test]
    fn xhttp_build_extra_non_object_rejected() {
        for v in [json!("s"), json!([1]), json!(null), json!(42)] {
            let x = config::XhttpSettings {
                extra: Some(v),
                ..Default::default()
            };
            let err = xb_err(&x);
            assert!(err.contains("Failed to unmarshal \"extra\""), "{err}");
            assert!(err.contains("cannot unmarshal"), "{err}");
        }
    }

    #[test]
    fn xhttp_build_extra_object_field_error() {
        let x = config::XhttpSettings {
            extra: Some(json!({"noGRPCHeader": "bad"})),
            ..Default::default()
        };
        let err = xb_err(&x);
        assert!(err.contains("Failed to unmarshal \"extra\""), "{err}");
        assert!(err.contains("cannot unmarshal string"), "{err}");
        assert!(err.contains("noGRPCHeader"), "{err}");
    }

    #[test]
    fn xhttp_build_mode_validation() {
        let bad = config::XhttpSettings {
            mode: Some("bogus".into()),
            ..Default::default()
        };
        let err = xb_err(&bad);
        assert!(
            err.starts_with("infra/conf: Failed to build XHTTP config. > "),
            "{err}"
        );
        assert!(err.contains("unsupported mode: bogus"), "{err}");
        for m in ["auto", "packet-up", "stream-up", "stream-one"] {
            let x = config::XhttpSettings {
                mode: Some(m.into()),
                ..Default::default()
            };
            assert!(xhttp_build_check(&x, "").is_ok(), "mode={m}");
        }
    }

    #[test]
    fn xhttp_build_padding_placement_validation() {
        let bad = config::XhttpSettings {
            x_padding_placement: Some("bogus".into()),
            ..Default::default()
        };
        assert!(xb_err(&bad).contains("unsupported padding placement: bogus"));
        for p in ["cookie", "header", "query", "queryInHeader"] {
            let x = config::XhttpSettings {
                x_padding_placement: Some(p.into()),
                ..Default::default()
            };
            assert!(xhttp_build_check(&x, "").is_ok(), "placement={p}");
        }
    }

    #[test]
    fn xhttp_build_padding_method_validation() {
        let bad = config::XhttpSettings {
            x_padding_method: Some("bogus".into()),
            ..Default::default()
        };
        assert!(xb_err(&bad).contains("unsupported padding method: bogus"));
        for m in ["repeat-x", "tokenish"] {
            let x = config::XhttpSettings {
                x_padding_method: Some(m.into()),
                ..Default::default()
            };
            assert!(xhttp_build_check(&x, "").is_ok(), "method={m}");
        }
    }

    #[test]
    fn xhttp_build_uplink_placement_validation() {
        // auto/body 在任意 mode 下合法。
        let body = config::XhttpSettings {
            uplink_data_placement: Some("body".into()),
            ..Default::default()
        };
        assert!(xhttp_build_check(&body, "").is_ok());
        // cookie/header 仅 packet-up 模式允许。
        for up in ["cookie", "header"] {
            let non_packet = config::XhttpSettings {
                uplink_data_placement: Some(up.into()),
                ..Default::default()
            };
            assert!(
                xb_err(&non_packet).contains("only in packet-up mode"),
                "{up} 非 packet-up 应拒绝"
            );
            let packet = config::XhttpSettings {
                uplink_data_placement: Some(up.into()),
                mode: Some("packet-up".into()),
                ..Default::default()
            };
            assert!(xhttp_build_check(&packet, "").is_ok(), "{up}+packet-up");
        }
        let bogus = config::XhttpSettings {
            uplink_data_placement: Some("bogus".into()),
            ..Default::default()
        };
        assert!(xb_err(&bogus).contains("unsupported uplink data placement: bogus"));
    }

    #[test]
    fn xhttp_build_uplink_method_get_requires_packet_up() {
        let get_default = config::XhttpSettings {
            uplink_http_method: Some("GET".into()),
            ..Default::default()
        };
        assert!(xb_err(&get_default).contains("uplinkHTTPMethod can be GET only in packet-up mode"));
        // 小写 get 归一为 GET，同样受限。
        let lowercase = config::XhttpSettings {
            uplink_http_method: Some("get".into()),
            ..Default::default()
        };
        assert!(xb_err(&lowercase).contains("uplinkHTTPMethod can be GET only in packet-up mode"));
        let get_packet = config::XhttpSettings {
            uplink_http_method: Some("GET".into()),
            mode: Some("packet-up".into()),
            ..Default::default()
        };
        assert!(xhttp_build_check(&get_packet, "").is_ok());
    }

    #[test]
    fn xhttp_build_session_and_seq_placement_validation() {
        let sess_bad = config::XhttpSettings {
            session_placement: Some("bogus".into()),
            ..Default::default()
        };
        assert!(xb_err(&sess_bad).contains("unsupported session placement: bogus"));
        let seq_bad = config::XhttpSettings {
            seq_placement: Some("bogus".into()),
            ..Default::default()
        };
        assert!(xb_err(&seq_bad).contains("unsupported seq placement: bogus"));
        for p in ["path", "cookie", "header", "query"] {
            let sess = config::XhttpSettings {
                session_placement: Some(p.into()),
                ..Default::default()
            };
            assert!(xhttp_build_check(&sess, "").is_ok(), "session={p}");
            let seq = config::XhttpSettings {
                seq_placement: Some(p.into()),
                ..Default::default()
            };
            assert!(xhttp_build_check(&seq, "").is_ok(), "seq={p}");
        }
    }

    #[test]
    fn xhttp_build_negative_max_header_bytes_rejected() {
        let neg = config::XhttpSettings {
            server_max_header_bytes: -1,
            ..Default::default()
        };
        assert!(xb_err(&neg).contains("invalid negative value of maxHeaderBytes"));
        let pos = config::XhttpSettings {
            server_max_header_bytes: 1024,
            ..Default::default()
        };
        assert!(xhttp_build_check(&pos, "").is_ok());
    }

    #[test]
    fn xhttp_build_xmux_connection_concurrency_conflict() {
        let both = config::XhttpSettings {
            xmux: Some(config::XmuxSettings {
                max_connections: Some(xb_range(10)),
                max_concurrency: Some(xb_range(20)),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(xb_err(&both)
            .contains("maxConnections cannot be specified together with maxConcurrency"));
        let only_conn = config::XhttpSettings {
            xmux: Some(config::XmuxSettings {
                max_connections: Some(xb_range(10)),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(xhttp_build_check(&only_conn, "").is_ok());
        let only_conc = config::XhttpSettings {
            xmux: Some(config::XmuxSettings {
                max_concurrency: Some(xb_range(20)),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(xhttp_build_check(&only_conc, "").is_ok());
    }

    #[test]
    fn xhttp_build_download_stream_one_rejected() {
        let x = config::XhttpSettings {
            mode: Some("stream-one".into()),
            download_settings: Some(Box::new(config::StreamSettings::default())),
            ..Default::default()
        };
        let err = xb_err(&x);
        assert!(
            err.contains("Can not use \"downloadSettings\" in \"stream-one\" mode."),
            "{err}"
        );
    }

    #[test]
    fn xhttp_build_download_unknown_network_rejected() {
        let x = config::XhttpSettings {
            download_settings: Some(Box::new(config::StreamSettings {
                network: Some("ftp".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let err = xb_err(&x);
        assert!(
            err.contains("Failed to build \"downloadSettings\""),
            "{err}"
        );
        assert!(err.contains("unknown transport protocol: ftp"), "{err}");
        // 大写协议名归一为小写后报错。
        let upper = config::XhttpSettings {
            download_settings: Some(Box::new(config::StreamSettings {
                network: Some("FTP".into()),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert!(xb_err(&upper).contains("unknown transport protocol: ftp"));
    }

    #[test]
    fn xhttp_build_download_network_enum_rejected() {
        for net in ["ssh", "bogus", "tcp-xyz", "quic2"] {
            let x = config::XhttpSettings {
                download_settings: Some(Box::new(config::StreamSettings {
                    network: Some(net.into()),
                    ..Default::default()
                })),
                ..Default::default()
            };
            let err = xb_err(&x);
            assert!(
                err.contains(&format!("unknown transport protocol: {net}")),
                "{net} -> {err}"
            );
        }
    }

    #[test]
    fn check_xhttp_download_settings_without_xhttp_ok() {
        // 无内层 xhttpSettings 时薄包装直接放行。
        assert!(check_xhttp_download_settings(&config::StreamSettings::default()).is_ok());
    }

    fn warp_b64(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// 真实的 P-256 PKCS#8 私钥（测试固定值，可公开）——官方会做 `x509.ParsePKCS8PrivateKey`。
    const WARP_PK: &str = "MHcCAQEEIBg3VfDQ7/K7da943gjTcyocb2mIgXaSEsPX8c24wVtaoAoGCCqGSM49AwEHoUQDQgAE254ZpGBGPDxrqtUhn1mJnMSGT9AeTNUiIqChxA5LhnFKMYFYsdppZ1yb00AVEO0n3vaEhDqa4VS8NaLD4lj0OA==";
    /// 对应的 P-256 PKIX 公钥。
    const WARP_PUB: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE254ZpGBGPDxrqtUhn1mJnMSGT9AeTNUiIqChxA5LhnFKMYFYsdppZ1yb00AVEO0n3vaEhDqa4VS8NaLD4lj0OA==";

    fn warp_private_key() -> String {
        WARP_PK.to_string()
    }

    fn warp_public_key() -> String {
        WARP_PUB.to_string()
    }

    fn warp_settings() -> config::MasqueWarpSettings {
        config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: Some(warp_public_key()),
            address: Some(vec![
                "1.1.1.1/32".to_string(),
                "2606:4700::1/128".to_string(),
            ]),
        }
    }

    fn warp_stream(
        warp: Option<config::MasqueWarpSettings>,
        user: Option<&str>,
        pass: Option<&str>,
    ) -> config::StreamSettings {
        config::StreamSettings {
            network: Some("masque".to_string()),
            masque_settings: Some(config::MasqueStreamSettings {
                user: user.map(str::to_string),
                pass: pass.map(str::to_string),
                warp,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn masque_warp_early_return_ok() {
        // 非 masque 网络直接放行。
        let tcp = config::StreamSettings {
            network: Some("tcp".into()),
            ..Default::default()
        };
        assert!(check_masque_warp(&tcp).is_ok());
        assert!(check_masque_warp(&config::StreamSettings::default()).is_ok());
        // masque 但无 masqueSettings。
        let no_ms = config::StreamSettings {
            network: Some("masque".into()),
            ..Default::default()
        };
        assert!(check_masque_warp(&no_ms).is_ok());
        // 有 masqueSettings 但无 warp。
        assert!(check_masque_warp(&warp_stream(None, None, None)).is_ok());
    }

    #[test]
    fn masque_warp_user_pass_conflict() {
        for (u, p) in [
            (Some("u"), None::<&str>),
            (None, Some("p")),
            (Some("u"), Some("p")),
        ] {
            let ss = warp_stream(Some(config::MasqueWarpSettings::default()), u, p);
            let err = check_masque_warp(&ss).unwrap_err();
            assert!(err.contains("can't be used with \"warp\""), "{err}");
        }
    }

    #[test]
    fn masque_warp_empty_private_key() {
        let w = config::MasqueWarpSettings {
            private_key: Some("   ".into()),
            ..Default::default()
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(err.contains("invalid \"privateKey\" in \"warp\""), "{err}");
        assert!(err.contains("empty key"), "{err}");
    }

    #[test]
    fn masque_warp_illegal_private_base64() {
        let w = config::MasqueWarpSettings {
            private_key: Some("!!!bad".into()),
            ..Default::default()
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(err.contains("illegal base64 data at input byte 0"), "{err}");
    }

    #[test]
    fn masque_warp_private_not_der() {
        // "xxxx" 的标准 base64，首字节 0x78 != 0x30。
        let w = config::MasqueWarpSettings {
            private_key: Some("eHh4eA==".into()),
            ..Default::default()
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(
            err.contains("neither a PKCS #8 nor a SEC 1 private key"),
            "{err}"
        );
    }

    #[test]
    fn masque_warp_private_truncated_sequence() {
        // `SEQUENCE{INTEGER 0}`：PKCS#8 缺 AlgorithmIdentifier、SEC1 缺 privateKey，
        // 官方两种解析都失败，报 neither。
        let w = config::MasqueWarpSettings {
            private_key: Some(warp_b64(&[0x30, 0x02, 0x01, 0x00])),
            ..Default::default()
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(
            err.contains("neither a PKCS #8 nor a SEC 1 private key"),
            "{err}"
        );
    }

    #[test]
    fn masque_warp_empty_public_key() {
        let w = config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: None,
            ..Default::default()
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(err.contains("invalid \"publicKey\" in \"warp\""), "{err}");
        assert!(err.contains("empty key"), "{err}");
    }

    #[test]
    fn masque_warp_illegal_public_base64() {
        let w = config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: Some("!!!".into()),
            ..Default::default()
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(err.contains("invalid \"publicKey\" in \"warp\""), "{err}");
        assert!(err.contains("illegal base64 data at input byte 0"), "{err}");
    }

    #[test]
    fn masque_warp_public_not_pkix() {
        let w = config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: Some("eHh4eA==".into()),
            ..Default::default()
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(err.contains("not a PKIX public key"), "{err}");
    }

    #[test]
    fn masque_warp_address_missing() {
        let w = config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: Some(warp_public_key()),
            address: None,
        };
        let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
        assert!(err.contains("\"address\" in \"warp\" is not set"), "{err}");
    }

    #[test]
    fn masque_warp_invalid_address() {
        for a in ["not-an-ip", "1.2.3.4/99", "1.2.3.4/abc", "999.1.1.1"] {
            let w = config::MasqueWarpSettings {
                private_key: Some(warp_private_key()),
                public_key: Some(warp_public_key()),
                address: Some(vec![a.to_string()]),
            };
            let err = check_masque_warp(&warp_stream(Some(w), None, None)).unwrap_err();
            assert!(
                err.contains("invalid \"address\" in \"warp\""),
                "{a} -> {err}"
            );
        }
    }

    #[test]
    fn masque_warp_duplicate_address_family() {
        let v4 = config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: Some(warp_public_key()),
            address: Some(vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()]),
        };
        let err = check_masque_warp(&warp_stream(Some(v4), None, None)).unwrap_err();
        assert!(
            err.contains("at most one IPv4 and one IPv6 address"),
            "{err}"
        );
        let v6 = config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: Some(warp_public_key()),
            address: Some(vec!["2001:db8::1".to_string(), "2001:db8::2".to_string()]),
        };
        let err = check_masque_warp(&warp_stream(Some(v6), None, None)).unwrap_err();
        assert!(
            err.contains("at most one IPv4 and one IPv6 address"),
            "{err}"
        );
    }

    #[test]
    fn masque_warp_happy_path_no_prefix() {
        let w = config::MasqueWarpSettings {
            private_key: Some(warp_private_key()),
            public_key: Some(warp_public_key()),
            address: Some(vec!["1.1.1.1".to_string(), "2606:4700::1".to_string()]),
        };
        assert!(check_masque_warp(&warp_stream(Some(w), None, None)).is_ok());
    }

    #[test]
    fn masque_warp_happy_path_prefix_boundaries() {
        // /32 与 /128 为 v4/v6 合法前缀上界。
        assert!(check_masque_warp(&warp_stream(Some(warp_settings()), None, None)).is_ok());
    }

    fn der_bytes(b64: &str) -> Vec<u8> {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("valid base64")
    }

    #[test]
    fn der_oid_decodes_dotted_form() {
        // 1.2.840.10045.2.1 (ecPublicKey)
        assert_eq!(
            der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]).as_deref(),
            Some("1.2.840.10045.2.1")
        );
        // 1.3.101.112 (Ed25519)
        assert_eq!(der_oid(&[0x2b, 0x65, 0x70]).as_deref(), Some("1.3.101.112"));
        assert_eq!(der_oid(&[]), None);
    }

    #[test]
    fn warp_private_key_sec1_p256_ok() {
        // `WARP_PK` 是 SEC1（`ECPrivateKey`）形态，不是 PKCS#8。
        assert_eq!(warp_private_key_check(&der_bytes(WARP_PK)), Ok(()));
        assert_eq!(
            sec1_curve(&der_bytes(WARP_PK)).as_deref(),
            Some(OID_PRIME256V1)
        );
        // SEC1 有四项（version/privateKey/[0]/[1]），PKCS#8 口径必须拒绝。
        assert_eq!(pkcs8_kind(&der_bytes(WARP_PK)), WarpKeyKind::Invalid);
    }

    #[test]
    fn warp_private_key_reports_neither_on_bogus_der() {
        // 官方对「结构不合法的 DER」报 neither a PKCS #8 nor a SEC 1 private key。
        assert_eq!(
            warp_private_key_check(&der_bytes("MBMGByqGSM49AgEGCCqGSM49AwEH")),
            Err("neither a PKCS #8 nor a SEC 1 private key")
        );
        assert_eq!(
            warp_private_key_check(&[]),
            Err("neither a PKCS #8 nor a SEC 1 private key")
        );
    }

    #[test]
    fn warp_private_key_reports_not_p256_on_p384() {
        // P-384 的 PKCS#8：结构合法、算法合法，只是曲线不是 P-256。
        // 密钥是一次性测试用，可公开。
        const P384_PKCS8: &str = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAyvqjJ7aoRXlgv\
tZmcsx7P7QylxXAWz8lvImgs50ow3cC6MAWdxJqjiWB2mRDtMzuhZANiAAQEImNf6nNGLwE+VnejJPrdtRk\
16PAVS5KC2KmBlLtPplucNmRHVh21E/fOmJT8l5les0I87OgrW/mGvk5j+9eJFb9t3WDZfuBjdZ+cSi0RnIrY\
j3Ve6cYejg0hY5Wq2fA=";
        assert_eq!(
            pkcs8_kind(&der_bytes(P384_PKCS8)),
            WarpKeyKind::Ec("1.3.132.0.34".to_string())
        );
        assert_eq!(
            warp_private_key_check(&der_bytes(P384_PKCS8)),
            Err("not an ECDSA P-256 key")
        );
    }

    #[test]
    fn warp_public_key_accepts_pkix_and_reports_tag_mismatch() {
        assert_eq!(warp_public_key_check(&der_bytes(WARP_PUB)), Ok(()));
        // 顶层不是 SEQUENCE：Go 报 `publicKeyInfo @<头长>`。
        assert_eq!(
            warp_public_key_check(&[0x00, 0x00, 0x00]),
            Err(
                "not a PKIX public key > asn1: structure error: tags don't match (16 vs \
{class:0 tag:0 length:0 isCompound:false}) \
{optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> \
stringType:0 timeType:0 set:false omitEmpty:false} publicKeyInfo @2"
                    .to_string()
            )
        );
    }
}
