//! `geosite:` / `ext:` 域名规则的 `geosite.dat` 加载。
//!
//! 对应官方 `common/geodata`：`checkFile`（Build 期只校验 code 是否存在）、
//! `loadSite`（运行时按 code + `@` 属性过滤逐条吐出域名）。dat 是 protobuf
//! 消息流（顶层 `GeoSiteList{entry:[GeoSite{code, domain:[Domain{type, value,
//! attribute:[{key}]}]}]}`），这里一次读出整份文件再按 code 建索引。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::geoip::read_dat;

/// 官方 `Domain.Type` 的零值/枚举值。
pub(crate) const SUBSTR: i32 = 0;
pub(crate) const REGEX: i32 = 1;
pub(crate) const DOMAIN: i32 = 2;
pub(crate) const FULL: i32 = 3;

/// 一条 dat 里的域名条目：类型 + 原值 + 属性 key 列表。
pub(crate) type SiteDomain = (i32, String, Vec<String>);

fn read_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    let mut shift = 0;
    loop {
        let byte = *b.get(*i)?;
        *i += 1;
        out |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(out);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// 遍历一段 protobuf，回调 `(field, wire, Option<(start, end)>, varint)`。
fn walk<F: FnMut(u64, u8, Option<(usize, usize)>, u64)>(b: &[u8], mut f: F) {
    let mut i = 0;
    while i < b.len() {
        let Some(key) = read_varint(b, &mut i) else {
            return;
        };
        let field = key >> 3;
        let wire = (key & 7) as u8;
        match wire {
            0 => {
                let Some(v) = read_varint(b, &mut i) else {
                    return;
                };
                f(field, wire, None, v);
            }
            2 => {
                let Some(len) = read_varint(b, &mut i) else {
                    return;
                };
                let start = i;
                let end = i + len as usize;
                if end > b.len() {
                    return;
                }
                i = end;
                f(field, wire, Some((start, end)), 0);
            }
            5 => i += 4,
            1 => i += 8,
            _ => return,
        }
    }
}

fn parse_domain(msg: &[u8]) -> SiteDomain {
    let mut kind = SUBSTR;
    let mut value = String::new();
    let mut attrs = Vec::new();
    walk(msg, |field, wire, range, v| {
        if wire == 0 {
            if field == 1 {
                kind = v as i32;
            }
            return;
        }
        let Some((s, e)) = range else { return };
        let body = &msg[s..e];
        match field {
            2 => value = String::from_utf8_lossy(body).into_owned(),
            3 => {
                let mut key = String::new();
                walk(body, |f2, w2, r2, _| {
                    if f2 == 1 && w2 == 2 {
                        if let Some((s2, e2)) = r2 {
                            key = String::from_utf8_lossy(&body[s2..e2]).into_owned();
                        }
                    }
                });
                if !key.is_empty() {
                    attrs.push(key);
                }
            }
            _ => {}
        }
    });
    (kind, value, attrs)
}

fn parse_dat(data: &[u8]) -> Vec<(String, Vec<SiteDomain>)> {
    let mut out = Vec::new();
    walk(data, |field, wire, range, _| {
        if field != 1 || wire != 2 {
            return;
        }
        let Some((s, e)) = range else { return };
        let entry = &data[s..e];
        let mut code = String::new();
        let mut domains = Vec::new();
        walk(entry, |f2, w2, r2, _| {
            let Some((s2, e2)) = r2 else { return };
            let body = &entry[s2..e2];
            match (f2, w2) {
                (1, 2) => code = String::from_utf8_lossy(body).into_owned(),
                (2, 2) => domains.push(parse_domain(body)),
                _ => {}
            }
        });
        if !code.is_empty() {
            out.push((code, domains));
        }
    });
    out
}

fn cached(file: &str) -> Result<Vec<(String, Vec<SiteDomain>)>, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<(String, Vec<SiteDomain>)>>>> =
        OnceLock::new();
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = cache.get(file) {
        return Ok(hit.clone());
    }
    let data = read_dat(file)?;
    let list = parse_dat(&data);
    cache.insert(file.to_string(), list.clone());
    Ok(list)
}

/// 官方 `checkFile`：code 不存在时报 `failed to check code <CODE> from <file> > EOF`。
pub(crate) fn check_code(file: &str, code: &str) -> Result<(), String> {
    let code = code.to_ascii_uppercase();
    let list = cached(file)?;
    if list.iter().any(|(c, _)| *c == code) {
        Ok(())
    } else {
        Err(format!("failed to check code {code} from {file} > EOF"))
    }
}

/// 官方 `loadSite`：该 code 下**同时带全部 `@` 属性**的域名，按 dat 内顺序。
pub(crate) fn load_domains(file: &str, code: &str, attrs: &str) -> Result<Vec<SiteDomain>, String> {
    let code = code.to_ascii_uppercase();
    let want: Vec<String> = if attrs.is_empty() {
        Vec::new()
    } else {
        attrs.split('@').map(|s| s.to_string()).collect()
    };
    let list = cached(file)?;
    let Some((_, domains)) = list.into_iter().find(|(c, _)| *c == code) else {
        return Err(format!("failed to check code {code} from {file} > EOF"));
    };
    Ok(domains
        .into_iter()
        .filter(|(_, _, keys)| want.iter().all(|w| keys.iter().any(|k| k == w)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    fn field_bytes(field: u64, body: &[u8]) -> Vec<u8> {
        let mut out = encode_varint((field << 3) | 2);
        out.extend(encode_varint(body.len() as u64));
        out.extend_from_slice(body);
        out
    }

    fn domain_msg(kind: u64, value: &str, attrs: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        if kind != 0 {
            out.extend(encode_varint(1 << 3));
            out.extend(encode_varint(kind));
        }
        out.extend(field_bytes(2, value.as_bytes()));
        for a in attrs {
            out.extend(field_bytes(3, &field_bytes(1, a.as_bytes())));
        }
        out
    }

    fn site_msg(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
        let mut out = field_bytes(1, code.as_bytes());
        for d in domains {
            out.extend(field_bytes(2, d));
        }
        field_bytes(1, &out)
    }

    #[test]
    fn parse_dat_reads_type_value_and_attrs() {
        let dat: Vec<u8> = [
            site_msg(
                "TEST",
                &[
                    domain_msg(0, "sub.test", &[]),
                    domain_msg(2, "dom.test", &["cn"]),
                    domain_msg(3, "full.test", &["cn", "ads"]),
                    domain_msg(1, "^re\\.test$", &[]),
                ],
            ),
            site_msg("OTHER", &[domain_msg(0, "other.test", &[])]),
        ]
        .concat();
        let list = parse_dat(&dat);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].0, "TEST");
        assert_eq!(list[0].1.len(), 4);
        assert_eq!(list[0].1[2].0, FULL);
        assert_eq!(list[0].1[2].2, vec!["cn".to_string(), "ads".to_string()]);
    }
}
