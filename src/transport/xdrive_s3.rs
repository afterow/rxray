//! `xdrive` 的 `service: "s3"` 后端：S3 兼容对象存储上的 put/get/delete/list
//! （官方 `transport/internet/xdrive/s3.go`）。
//!
//! 关键点都在签名上：SigV4 的 canonical request 用的是**已转义但未二次转义**的路径
//! （空格 `%20`、`/` 保留、其它按 AWS 规则大写转义），签名头只覆盖
//! `content-type`（PUT 时）、`host`、`x-amz-content-sha256`、`x-amz-date`，
//! 有 session token 时再加 `x-amz-security-token`。重定向一律不跟随（签名会失效）。

use crate::util::lockok::LockOk;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const MAX_ATTEMPTS: usize = 8;
const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(8);
const MAX_SEGMENT_BYTES: usize = 16 << 20;

/// 官方 `s3Region`：空值按 `us-east-1`。
fn region_of(region: &str) -> String {
    if region.is_empty() {
        "us-east-1".to_string()
    } else {
        region.to_string()
    }
}

/// 官方 `validS3Name`：不允许控制字符与反斜杠，`/` 分隔的每段都不能空、`.`、`..`。
pub(crate) fn valid_s3_name(name: &str) -> bool {
    if name
        .chars()
        .any(|c| (c as u32) < 0x20 || c == '\u{7f}' || c == '\\')
    {
        return false;
    }
    name.split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// 官方 `s3EscapePath`：只放行 `a-z A-Z 0-9 - _ . ~ /`，其余 `%XX` 大写。
pub(crate) fn escape_path(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' | '/' => out.push(ch),
            _ => {
                let code = ch as u32;
                // 只处理单字节可转义范围（多字节字符按 UTF-8 逐字节转义更稳，但
                // 官方 `s3EscapePath` 遍历的是 `[]byte`，这里按字节等价处理）。
                if code < 0x80 {
                    out.push('%');
                    out.push_str(&format!("{code:02X}"));
                } else {
                    for b in ch.to_string().as_bytes() {
                        out.push('%');
                        out.push_str(&format!("{b:02X}"));
                    }
                }
            }
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn hmac(key: &[u8], value: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// 查询参数编码：官方把 `url.Values.Encode()` 的 `+` 换成 `%20`，其余保持。
fn encode_query(pairs: &[(String, String)]) -> String {
    let mut sorted: Vec<_> = pairs.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    sorted
        .iter()
        .map(|(k, v)| format!("{}={}", escape_path(k), escape_path(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[derive(Clone, Debug)]
struct S3Config {
    endpoint: String,
    bucket: String,
    region: String,
    path_style: bool,
    access_key: String,
    secret_key: String,
    token: String,
    folder_prefix: String,
}

impl S3Config {
    fn from_settings(x: &crate::conf::config::XdriveSettings) -> Result<Self, String> {
        let s3 =
            x.s3.as_ref()
                .ok_or_else(|| "service \"s3\" needs an \"s3\" object".to_string())?;
        let field = |k: &str| s3.get(k).and_then(|v| v.as_str()).unwrap_or("");
        let endpoint = field("endpoint");
        let bucket = field("bucket");
        let path_style = s3
            .get("pathStyle")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if x.secrets.len() < 2 || x.secrets.len() > 3 {
            return Err(
                "S3 needs AccessKeyID, SecretAccessKey and optionally SessionToken in secrets"
                    .into(),
            );
        }
        let folder = x
            .remote_folder
            .clone()
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_string();
        Ok(Self {
            endpoint: endpoint.to_string(),
            bucket: bucket.to_string(),
            region: region_of(field("region")),
            path_style,
            access_key: x.secrets[0].clone(),
            secret_key: x.secrets[1].clone(),
            token: x.secrets.get(2).cloned().unwrap_or_default(),
            folder_prefix: format!("{folder}/"),
        })
    }

    /// `(scheme://authority, 基础路径)`；path-style 把桶名挂在路径上，
    /// virtual-host-style 把桶名挂到 host 前面。
    fn base(&self) -> Result<(String, String), String> {
        let (scheme, rest) = self
            .endpoint
            .split_once("://")
            .ok_or_else(|| "S3 endpoint must be an http(s) URL".to_string())?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let mut base_path = escape_path(path);
        if !base_path.ends_with('/') {
            base_path.push('/');
        }
        if self.path_style {
            base_path.push_str(&escape_path(&self.bucket));
            base_path.push('/');
            Ok((format!("{scheme}://{authority}"), base_path))
        } else {
            Ok((
                format!("{scheme}://{}.{}", self.bucket, authority),
                base_path,
            ))
        }
    }

    fn object_key(&self, name: &str) -> Result<String, String> {
        if !valid_s3_name(name) {
            return Err("invalid relative S3 object name".into());
        }
        let key = format!("{}{}", self.folder_prefix, name);
        if key.len() > 1024 {
            return Err("S3 object key exceeds 1024 bytes".into());
        }
        Ok(key)
    }
}

/// 一条 S3 存储。凭据/分段前缀共享，签名与请求各自独立。
pub(crate) struct S3Storage {
    cfg: S3Config,
    base: (String, String),
    /// 单调的退避起点（官方 `s3Shared.backoff` 初值 200 ms，成功后可保留加倍）；
    /// 这里只保留“上次退避”以便跨请求沿用同一节奏。
    backoff: Mutex<Duration>,
    last_status: Mutex<(Instant, u16)>,
}

impl std::fmt::Debug for S3Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Storage")
            .field("bucket", &self.cfg.bucket)
            .field("prefix", &self.cfg.folder_prefix)
            .finish()
    }
}

fn jitter(backoff: Duration) -> Duration {
    let half = backoff / 2;
    if half.is_zero() {
        return backoff;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    half + Duration::from_nanos(nanos % half.as_nanos().max(1) as u64)
}

fn now_stamps() -> (String, String) {
    // 手工算 UTC：不引 chrono，直接用 `SystemTime` 秒数转日历。
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs / 86400;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    (
        format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z"),
        format!("{y:04}{m:02}{d:02}"),
    )
}

/// 1970-01-01 起的天数 → (年, 月, 日)，Howard Hinnant 的算法。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn xml_tag(payload: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = payload.find(&open)? + open.len();
    let end = payload[start..].find(&close)? + start;
    Some(payload[start..end].to_string())
}

fn xml_tags(payload: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(i) = payload[pos..].find(&open) {
        let start = pos + i + open.len();
        let Some(j) = payload[start..].find(&close) else {
            break;
        };
        out.push(payload[start..start + j].to_string());
        pos = start + j + close.len();
    }
    out
}

/// 官方 `s3ErrorCode`：只认 `<Error><Code>…</Code></Error>`。
fn error_code(payload: &[u8]) -> String {
    let text = String::from_utf8_lossy(payload);
    xml_tag(&text, "Code").unwrap_or_default()
}

fn missing(status: u16, payload: &[u8]) -> bool {
    if status != 404 {
        return false;
    }
    let code = error_code(payload);
    code == "NoSuchKey" || code == "NotFound"
}

fn response_error(method: &str, status: u16, payload: &[u8]) -> String {
    let code = error_code(payload);
    if code.is_empty() {
        format!("S3 {method} answered {status}")
    } else {
        format!("S3 {method} answered {status} ({code:?})")
    }
}

fn retryable_status(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

#[derive(Debug, Default)]
struct ListPage {
    truncated: bool,
    next_token: String,
    contents: Vec<String>,
    prefixes: Vec<String>,
}

fn parse_list_page(payload: &[u8]) -> Result<ListPage, String> {
    let text = String::from_utf8_lossy(payload);
    if !text.contains("<ListBucketResult") {
        return Err("invalid S3 list response".into());
    }
    Ok(ListPage {
        truncated: xml_tag(&text, "IsTruncated")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
        next_token: xml_tag(&text, "NextContinuationToken").unwrap_or_default(),
        contents: xml_tags(&text, "Key"),
        prefixes: xml_tags(&text, "Prefix"),
    })
}

impl S3Storage {
    pub(crate) fn build(x: &crate::conf::config::XdriveSettings) -> Result<Self, String> {
        let cfg = S3Config::from_settings(x)?;
        let base = cfg.base()?;
        Ok(Self {
            cfg,
            base,
            backoff: Mutex::new(INITIAL_BACKOFF),
            last_status: Mutex::new((Instant::now(), 0)),
        })
    }

    fn sign(
        &self,
        method: &str,
        host: &str,
        escaped_path: &str,
        raw_query: &str,
        content_type: Option<&str>,
        payload_hash: &str,
        headers: &mut Vec<(String, String)>,
    ) -> String {
        let (stamp, date) = now_stamps();
        headers.push(("X-Amz-Date".into(), stamp.clone()));
        headers.push(("X-Amz-Content-Sha256".into(), payload_hash.to_string()));
        let mut canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{stamp}\n");
        let mut signed = "host;x-amz-content-sha256;x-amz-date".to_string();
        if let Some(ct) = content_type {
            canonical_headers = format!("content-type:{ct}\n{canonical_headers}");
            signed = format!("content-type;{signed}");
        }
        if !self.cfg.token.is_empty() {
            headers.push(("X-Amz-Security-Token".into(), self.cfg.token.clone()));
            canonical_headers.push_str(&format!(
                "x-amz-security-token:{}\n",
                self.cfg
                    .token
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            signed.push_str(";x-amz-security-token");
        }
        let canonical = format!(
            "{method}\n{escaped_path}\n{raw_query}\n{canonical_headers}\n{signed}\n{payload_hash}"
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.cfg.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            sha256_hex(canonical.as_bytes())
        );
        let mut key = hmac(format!("AWS4{}", self.cfg.secret_key).as_bytes(), &date);
        key = hmac(&key, &self.cfg.region);
        key = hmac(&key, "s3");
        key = hmac(&key, "aws4_request");
        let signature = hex::encode(hmac(&key, &to_sign));
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
            self.cfg.access_key
        )
    }

    /// 单次尝试。`key` 为空表示桶级请求（LIST）。
    fn attempt(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>, Duration), String> {
        let (host_url, base_path) = &self.base;
        let escaped_path = format!("{base_path}{}", escape_path(key));
        let raw_query = encode_query(query);
        let payload_hash = sha256_hex(body.unwrap_or(&[]));
        let mut headers: Vec<(String, String)> = Vec::new();
        let content_type = (method == "PUT").then_some("application/octet-stream");
        if let Some(ct) = content_type {
            headers.push(("Content-Type".into(), ct.to_string()));
        }
        let host = host_url
            .split_once("://")
            .map(|(_, h)| h)
            .unwrap_or(host_url);
        let auth = self.sign(
            method,
            host,
            &escaped_path,
            &raw_query,
            content_type,
            &payload_hash,
            &mut headers,
        );
        headers.push(("Authorization".into(), auth));
        let target = if raw_query.is_empty() {
            escaped_path
        } else {
            format!("{escaped_path}?{raw_query}")
        };
        let (status, resp_headers, payload) =
            crate::util::configfetch::http_send(method, host_url, &target, &headers, body)
                .map_err(|e| format!("S3 request failed > {e}"))?;
        let mut after = Duration::ZERO;
        if let Some((_, raw)) = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        {
            if let Ok(secs) = raw.trim().parse::<i64>() {
                if secs > 0 {
                    after = std::cmp::min(Duration::from_secs(secs as u64), MAX_BACKOFF);
                }
            }
        }
        if payload.len() > MAX_SEGMENT_BYTES {
            return Err("S3 response exceeds size limit".into());
        }
        Ok((status, payload, after))
    }

    fn do_call(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut backoff = { *self.backoff.lock_ok() };
        let mut last_err = String::new();
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(std::cmp::min(jitter(backoff), MAX_BACKOFF));
                backoff = std::cmp::min(backoff * 2, MAX_BACKOFF);
            }
            match self.attempt(method, key, query, body) {
                Ok((status, payload, after)) => {
                    if !retryable_status(status) {
                        *self.backoff.lock_ok() = INITIAL_BACKOFF;
                        return Ok((status, payload));
                    }
                    last_err = response_error(method, status, &payload);
                    if !after.is_zero() {
                        std::thread::sleep(std::cmp::min(after, MAX_BACKOFF));
                    }
                }
                Err(e) => last_err = e,
            }
        }
        *self.backoff.lock_ok() = std::cmp::min(backoff, MAX_BACKOFF);
        Err(last_err)
    }

    /// 官方 `list`：`list-type=2`、`max-keys=1000`，可带 `delimiter`，按
    /// `continuation-token` 翻页，并对越界 key 报错。
    fn list_pages(
        &self,
        prefix: &str,
        delimiter: &str,
        mut visit: impl FnMut(&ListPage) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut query = vec![
            ("list-type".to_string(), "2".to_string()),
            ("prefix".to_string(), prefix.to_string()),
            ("max-keys".to_string(), "1000".to_string()),
        ];
        if !delimiter.is_empty() {
            query.push(("delimiter".to_string(), delimiter.to_string()));
        }
        let mut seen = std::collections::HashSet::new();
        loop {
            let (status, payload) = self.do_call("GET", "", &query, None)?;
            if status != 200 {
                return Err(response_error("LIST", status, &payload));
            }
            let page = parse_list_page(&payload)?;
            for key in &page.contents {
                if !key.starts_with(prefix) {
                    return Err("S3 returned an object outside the requested prefix".into());
                }
            }
            for p in &page.prefixes {
                if !p.starts_with(prefix) {
                    return Err("S3 returned a directory outside the requested prefix".into());
                }
            }
            if page.truncated
                && (page.next_token.is_empty() || !seen.insert(page.next_token.clone()))
            {
                return Err("S3 list pagination did not advance".into());
            }
            visit(&page)?;
            if !page.truncated {
                return Ok(());
            }
            query.retain(|(k, _)| k != "continuation-token");
            query.push(("continuation-token".to_string(), page.next_token));
        }
    }

    pub(crate) fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let key = self.cfg.object_key(name)?;
        let (status, payload) = self.do_call("PUT", &key, &[], Some(data))?;
        if status != 200 {
            return Err(response_error("PUT", status, &payload));
        }
        Ok(())
    }

    pub(crate) fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        let key = self.cfg.object_key(name)?;
        let (status, payload) = self.do_call("GET", &key, &[], None)?;
        if missing(status, &payload) {
            return Err(format!("xdrive: {name} not found"));
        }
        if status != 200 {
            return Err(response_error("GET", status, &payload));
        }
        Ok(payload)
    }

    pub(crate) fn delete(&self, name: &str) -> Result<(), String> {
        let key = self.cfg.object_key(name)?;
        let (status, payload) = self.do_call("DELETE", &key, &[], None)?;
        if status != 204 && status != 200 && !missing(status, &payload) {
            return Err(response_error("DELETE", status, &payload));
        }
        let head = format!("{key}/");
        self.list_pages(&head, "", |page| {
            for item in &page.contents {
                let (status, payload) = self.do_call("DELETE", item, &[], None)?;
                if status != 204 && status != 200 && !missing(status, &payload) {
                    return Err(response_error("DELETE", status, &payload));
                }
            }
            Ok(())
        })
    }

    pub(crate) fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut key = self.cfg.object_key(prefix)?;
        key.push('/');
        let mut seen = std::collections::HashSet::new();
        let mut entries = Vec::new();
        let mut add = |full: &str, entries: &mut Vec<String>| {
            let rest = full.strip_prefix(&key).unwrap_or(full);
            let name = rest.split('/').next().unwrap_or("");
            if !name.is_empty() && valid_s3_name(name) && seen.insert(name.to_string()) {
                entries.push(name.to_string());
            }
        };
        let mut collected_contents: Vec<String> = Vec::new();
        let mut collected_prefixes: Vec<String> = Vec::new();
        self.list_pages(&key, "/", |page| {
            collected_contents.extend(page.contents.iter().cloned());
            collected_prefixes.extend(page.prefixes.iter().cloned());
            Ok(())
        })?;
        for item in collected_contents {
            add(&item, &mut entries);
        }
        for item in collected_prefixes {
            add(&item, &mut entries);
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_path_matches_aws_rules() {
        assert_eq!(escape_path("a b/c~d"), "a%20b/c~d");
        assert_eq!(escape_path("a+b"), "a%2Bb");
        assert_eq!(escape_path("中文"), "%E4%B8%AD%E6%96%87");
    }

    #[test]
    fn valid_names_reject_dots_and_backslash() {
        assert!(valid_s3_name("streams/s1/c2s/000000000.seg"));
        assert!(!valid_s3_name("a//b"));
        assert!(!valid_s3_name("a/../b"));
        assert!(!valid_s3_name("a\\b"));
    }

    #[test]
    fn civil_dates_are_right() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19000), (2022, 1, 8));
        // 2024-02-29
        assert_eq!(civil_from_days(19782), (2024, 2, 29));
    }

    #[test]
    fn list_page_parses_keys_and_truncation() {
        let xml = br#"<?xml version="1.0"?><ListBucketResult><IsTruncated>true</IsTruncated>
        <NextContinuationToken>tok</NextContinuationToken>
        <Contents><Key>pre/a</Key></Contents><CommonPrefixes><Prefix>pre/d/</Prefix></CommonPrefixes>
        </ListBucketResult>"#;
        let p = parse_list_page(xml).unwrap();
        assert!(p.truncated);
        assert_eq!(p.next_token, "tok");
        assert_eq!(p.contents, vec!["pre/a".to_string()]);
        assert_eq!(p.prefixes, vec!["pre/d/".to_string()]);
    }

    #[test]
    fn error_code_extracts_code_tag() {
        let xml = b"<Error><Code>NoSuchKey</Code><Message>x</Message></Error>";
        assert_eq!(error_code(xml), "NoSuchKey");
        assert!(missing(404, xml));
        assert!(!missing(403, xml));
    }

    fn xdrive(json: &str) -> crate::conf::config::XdriveSettings {
        serde_json::from_str(json).expect("XdriveSettings JSON 应可反序列化")
    }

    #[test]
    fn region_of_defaults_and_passthrough() {
        assert_eq!(region_of(""), "us-east-1");
        assert_eq!(region_of("eu-west-1"), "eu-west-1");
        assert_eq!(region_of("us-east-1"), "us-east-1");
    }

    #[test]
    fn sha256_hex_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_known_vector() {
        let mac = hmac(b"key", "The quick brown fox jumps over the lazy dog");
        assert_eq!(
            hex::encode(mac),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn encode_query_sorts_and_escapes() {
        let pairs = vec![
            ("b".to_string(), "2".to_string()),
            ("a".to_string(), "1".to_string()),
        ];
        assert_eq!(encode_query(&pairs), "a=1&b=2");
        let pairs2 = vec![("k".to_string(), "a b+c&d".to_string())];
        // 空格 → %20、+ → %2B、& → %26，避免查询参数注入。
        assert_eq!(encode_query(&pairs2), "k=a%20b%2Bc%26d");
    }

    #[test]
    fn xml_tag_extracts_and_missing() {
        assert_eq!(xml_tag("<A>hello</A>", "A"), Some("hello".to_string()));
        // 嵌套时取外层闭合标签前的全部内容。
        assert_eq!(
            xml_tag("<A><B>x</B></A>", "A"),
            Some("<B>x</B>".to_string())
        );
        assert_eq!(xml_tag("<A>x", "A"), None);
        assert_eq!(xml_tag("<B>x</B>", "A"), None);
    }

    #[test]
    fn xml_tags_collects_all() {
        assert_eq!(xml_tags("<K>a</K><K>b</K>", "K"), vec!["a", "b"]);
        // 第二个标签缺闭合时中断，保留已完整的第一个。
        assert_eq!(xml_tags("<K>a</K><K>b", "K"), vec!["a"]);
        assert!(xml_tags("", "K").is_empty());
    }

    #[test]
    fn response_error_with_and_without_code() {
        assert_eq!(
            response_error("PUT", 500, b"<Error><Code>X</Code></Error>"),
            r#"S3 PUT answered 500 ("X")"#
        );
        assert_eq!(
            response_error("GET", 403, b"<Error><Message>x</Message></Error>"),
            "S3 GET answered 403"
        );
        assert_eq!(response_error("DELETE", 404, b""), "S3 DELETE answered 404");
    }

    #[test]
    fn retryable_status_classification() {
        for s in [429u16, 500, 502, 503, 599] {
            assert!(retryable_status(s), "{s} 应可重试");
        }
        for s in [200u16, 204, 400, 403, 404, 600] {
            assert!(!retryable_status(s), "{s} 不应重试");
        }
    }

    #[test]
    fn jitter_stays_in_half_range() {
        let b = Duration::from_millis(200);
        for _ in 0..50 {
            let j = jitter(b);
            assert!(j >= b / 2 && j < b, "jitter={j:?} 应落在 [100ms,200ms)");
        }
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn s3_config_from_settings_validation_and_defaults() {
        // 缺 s3 对象。
        let err = S3Config::from_settings(&xdrive(r#"{"secrets":["a","b"]}"#)).unwrap_err();
        assert!(err.contains(r#"needs an "s3" object"#), "{err}");

        // secrets 数量必须 2~3。
        for sec in [r#"["a"]"#, r#"["a","b","c","d"]"#] {
            let err =
                S3Config::from_settings(&xdrive(&format!(r#"{{"secrets":{sec},"s3":{{}}}}"#)))
                    .unwrap_err();
            assert!(err.contains("AccessKeyID"), "{err}");
        }

        // 正常两密钥 + 缺省 region/pathStyle/token，remoteFolder 尾斜杠被裁剪后补回。
        let cfg = S3Config::from_settings(&xdrive(
            r#"{
            "secrets":["ak","sk"],
            "remoteFolder":"folder/sub/",
            "s3":{"endpoint":"http://h:9000","bucket":"b"}
        }"#,
        ))
        .unwrap();
        assert_eq!(cfg.region, "us-east-1");
        assert!(cfg.path_style);
        assert_eq!(cfg.access_key, "ak");
        assert_eq!(cfg.secret_key, "sk");
        assert_eq!(cfg.token, "");
        assert_eq!(cfg.folder_prefix, "folder/sub/");

        // 三密钥 + 显式 region/pathStyle=false；无 remoteFolder 时前缀为 "/"。
        let cfg2 = S3Config::from_settings(&xdrive(
            r#"{
            "secrets":["ak","sk","tok"],
            "s3":{"endpoint":"https://h","bucket":"b","region":"eu-west-1","pathStyle":false}
        }"#,
        ))
        .unwrap();
        assert_eq!(cfg2.region, "eu-west-1");
        assert!(!cfg2.path_style);
        assert_eq!(cfg2.token, "tok");
        assert_eq!(cfg2.folder_prefix, "/");
    }

    #[test]
    fn s3_config_base_path_and_virtual_host() {
        // path-style：桶名挂路径，endpoint 自带路径保留并补斜杠。
        let cfg = S3Config::from_settings(&xdrive(
            r#"{
            "secrets":["ak","sk"],
            "s3":{"endpoint":"http://s3.example.com:9000/data/","bucket":"bkt"}
        }"#,
        ))
        .unwrap();
        let (host, path) = cfg.base().unwrap();
        assert_eq!(host, "http://s3.example.com:9000");
        assert_eq!(path, "/data/bkt/");

        // virtual-host-style：桶名挂 host 前缀。
        let cfg2 = S3Config::from_settings(&xdrive(
            r#"{
            "secrets":["ak","sk"],
            "s3":{"endpoint":"https://s3.example.com","bucket":"bkt","pathStyle":false}
        }"#,
        ))
        .unwrap();
        let (host2, path2) = cfg2.base().unwrap();
        assert_eq!(host2, "https://bkt.s3.example.com");
        assert_eq!(path2, "/");

        // 缺 scheme 报错。
        let cfg3 = S3Config::from_settings(&xdrive(
            r#"{
            "secrets":["a","b"],
            "s3":{"endpoint":"s3.example.com","bucket":"b"}
        }"#,
        ))
        .unwrap();
        assert!(cfg3.base().is_err());
    }

    #[test]
    fn s3_config_object_key_prefix_and_limits() {
        let cfg = S3Config::from_settings(&xdrive(
            r#"{
            "secrets":["a","b"],
            "remoteFolder":"pre",
            "s3":{"endpoint":"http://h","bucket":"b"}
        }"#,
        ))
        .unwrap();
        assert_eq!(cfg.object_key("a/b.seg").unwrap(), "pre/a/b.seg");
        assert!(cfg.object_key("../x").is_err());
        assert!(cfg.object_key("a\\b").is_err());
        assert!(cfg.object_key("a//b").is_err());
        // 前缀 + 名称超过 1024 字节报错。
        let long = "a".repeat(1024);
        assert!(cfg.object_key(&long).is_err());
    }

    #[test]
    fn sign_assembles_aws4_headers() {
        // 带 session token：SignedHeaders 含 x-amz-security-token。
        let x = xdrive(
            r#"{
            "secrets":["ak","sk","tok"],
            "s3":{"endpoint":"http://s3.example.com:9000","bucket":"bkt","region":"us-east-1"}
        }"#,
        );
        let storage = S3Storage::build(&x).unwrap();
        let mut headers = Vec::new();
        let auth = storage.sign(
            "GET",
            "s3.example.com:9000",
            "/bkt/k",
            "",
            None,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            &mut headers,
        );
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=ak/"));
        assert!(auth.contains(
            "/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(headers.iter().any(|(k, _)| k == "X-Amz-Date"));
        assert!(headers.iter().any(|(k, _)| k == "X-Amz-Content-Sha256"));
        assert!(headers
            .iter()
            .any(|(k, v)| k == "X-Amz-Security-Token" && v == "tok"));

        // 无 token 的 PUT：content-type 排在 SignedHeaders 最前，且不带 security-token。
        let x2 = xdrive(
            r#"{
            "secrets":["ak","sk"],
            "s3":{"endpoint":"http://h","bucket":"b"}
        }"#,
        );
        let storage2 = S3Storage::build(&x2).unwrap();
        let mut headers2 = Vec::new();
        let auth2 = storage2.sign(
            "PUT",
            "h",
            "/b/k",
            "",
            Some("application/octet-stream"),
            "hash",
            &mut headers2,
        );
        assert!(auth2.contains(
            "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert!(!headers2.iter().any(|(k, _)| k == "X-Amz-Security-Token"));
    }
}
