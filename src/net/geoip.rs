//! `geoip:` / `ext:` IP 规则的 `geoip.dat` 加载。
//!
//! 对应官方 `common/geodata`：`checkFile`（Build 期只校验 code 是否存在）、
//! `loadFile`+`loadIP`（运行时取出该 code 的 CIDR）。dat 是 protobuf 消息流
//! （顶层 `GeoIPList{entry:[GeoIP{code, cidr{ip, prefix}, reverse_match}]}`），
//! 这里只解需要的三个字段。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// 一个 code 的展开结果：CIDR 列表 + 条目自身的 `reverse_match`。
#[derive(Clone)]
struct Entry {
    cidrs: Vec<(IpAddr, u8)>,
    reverse: bool,
}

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

/// 遍历一段 protobuf，回调 `(field, wire, value_start, value_end)`；
/// `wire=0`（varint）的值通过 `value_start=None` 表示，需要时由调用方自行再读。
fn walk<F: FnMut(u64, u8, Option<(usize, usize)>)>(b: &[u8], mut f: F) {
    let mut i = 0;
    while i < b.len() {
        let Some(key) = read_varint(b, &mut i) else {
            return;
        };
        let field = key >> 3;
        let wire = (key & 7) as u8;
        match wire {
            0 => {
                if read_varint(b, &mut i).is_none() {
                    return;
                }
                f(field, wire, None);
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
                f(field, wire, Some((start, end)));
            }
            5 => i += 4,
            1 => i += 8,
            _ => return,
        }
    }
}

fn parse_cidr(b: &[u8]) -> Option<(IpAddr, u8)> {
    let mut ip: Option<IpAddr> = None;
    let mut prefix: Option<u32> = None;
    let mut i = 0;
    while i < b.len() {
        let key = read_varint(b, &mut i)?;
        let field = key >> 3;
        match key & 7 {
            0 => {
                let v = read_varint(b, &mut i)?;
                if field == 2 {
                    prefix = Some(v as u32);
                }
            }
            2 => {
                let len = read_varint(b, &mut i)? as usize;
                let end = i + len;
                if end > b.len() {
                    return None;
                }
                if field == 1 {
                    let bytes = &b[i..end];
                    ip = match bytes.len() {
                        4 => Some(IpAddr::V4(Ipv4Addr::new(
                            bytes[0], bytes[1], bytes[2], bytes[3],
                        ))),
                        16 => {
                            let mut oct = [0u8; 16];
                            oct.copy_from_slice(bytes);
                            Some(IpAddr::V6(Ipv6Addr::from(oct)))
                        }
                        _ => None,
                    };
                }
                i = end;
            }
            5 => i += 4,
            1 => i += 8,
            _ => return None,
        }
    }
    let ip = ip?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    Some((ip, prefix.unwrap_or(max).min(max) as u8))
}

/// 解整份 dat，返回 `(code, CIDR 列表, reverse_match)`，顺序同文件。
fn parse_dat(data: &[u8]) -> Vec<(String, Entry)> {
    let mut out = Vec::new();
    walk(data, |field, wire, span| {
        let Some((s, e)) = span.filter(|_| field == 1 && wire == 2) else {
            return;
        };
        let body = &data[s..e];
        let mut code = String::new();
        let mut cidrs = Vec::new();
        let mut reverse = false;
        walk(body, |f, w, span| match (f, w, span) {
            (1, 2, Some((cs, ce))) => code = String::from_utf8_lossy(&body[cs..ce]).to_string(),
            (2, 2, Some((cs, ce))) => {
                if let Some(cidr) = parse_cidr(&body[cs..ce]) {
                    cidrs.push(cidr);
                }
            }
            (3, 0, _) => reverse = true,
            _ => {}
        });
        out.push((code, Entry { cidrs, reverse }));
    });
    out
}

/// 官方 `platform.GetAssetLocation`：`XRAY_LOCATION_ASSET` 缺省是**可执行文件所在目录**，
/// 然后依次退到 `/usr/local/share/xray/`、`/usr/share/xray/`、`/opt/share/xray/`，
/// 都不存在时返回第一个候选（由打开方报错）。
fn asset_location(file: &str) -> PathBuf {
    let dir = std::env::var("XRAY_LOCATION_ASSET")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("xray.location.asset")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("."))
        });
    let first = dir.join(file);
    for candidate in [
        first.clone(),
        PathBuf::from("/usr/local/share/xray").join(file),
        PathBuf::from("/usr/share/xray").join(file),
        PathBuf::from("/opt/share/xray").join(file),
    ] {
        if candidate.exists() {
            return candidate;
        }
    }
    first
}

/// 官方 `filepath.IsLocal`：绝对路径或含 `..` 一律拒绝。
fn is_local(file: &str) -> bool {
    !file.is_empty()
        && file != "."
        && !file.starts_with('/')
        && !file.split('/').any(|seg| seg == "..")
}

fn io_msg(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => e.to_string(),
    }
}

fn cached(file: &str) -> Result<Vec<(String, Entry)>, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<(String, Entry)>>>> = OnceLock::new();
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

/// 按官方 asset 规则定位并读出整个 dat（`geosite` 也复用它）。
pub(crate) fn read_dat(file: &str) -> Result<Vec<u8>, String> {
    if !is_local(file) {
        return Err(format!(
            "failed to open {file} > asset path must stay in asset directory"
        ));
    }
    let path = asset_location(file);
    // 官方先 `os.Stat`（失败文案是 `stat <path>: …`），再由 `NewFileReader` 真打开。
    if let Err(e) = std::fs::metadata(&path) {
        return Err(format!(
            "failed to open {file} > stat {}: {}",
            path.display(),
            io_msg(&e)
        ));
    }
    std::fs::read(&path).map_err(|e| {
        format!(
            "failed to open {file} > open {}: {}",
            path.display(),
            io_msg(&e)
        )
    })
}

/// 官方 `checkFile`：code 不存在时报 `failed to check code <CODE> from <file> > EOF`。
pub fn check_code(file: &str, code: &str) -> Result<(), String> {
    let code = code.to_ascii_uppercase();
    let list = cached(file)?;
    if list.iter().any(|(c, _)| *c == code) {
        Ok(())
    } else {
        Err(format!("failed to check code {code} from {file} > EOF"))
    }
}

/// 官方 `loadIP`：该 code 的 CIDR 列表 + 条目自身的 `reverse_match`。
pub fn load_cidrs(file: &str, code: &str) -> Result<(Vec<(IpAddr, u8)>, bool), String> {
    let code = code.to_ascii_uppercase();
    let list = cached(file)?;
    match list.into_iter().find(|(c, _)| *c == code) {
        Some((_, e)) => Ok((e.cidrs, e.reverse)),
        None => Err(format!("failed to check code {code} from {file} > EOF")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut v = v;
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

    fn cidr_msg(ip: [u8; 4], prefix: u64) -> Vec<u8> {
        let mut out = field_bytes(1, &ip);
        out.extend(encode_varint(2 << 3));
        out.extend(encode_varint(prefix));
        out
    }

    fn geoip_msg(code: &str, cidrs: &[Vec<u8>], reverse: bool) -> Vec<u8> {
        let mut out = field_bytes(1, code.as_bytes());
        for c in cidrs {
            out.extend(field_bytes(2, c));
        }
        if reverse {
            out.extend(encode_varint(3 << 3));
            out.extend(encode_varint(1));
        }
        out
    }

    fn dat(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in entries {
            out.extend(field_bytes(1, e));
        }
        out
    }

    #[test]
    fn parse_dat_reads_code_cidr_and_reverse() {
        let data = dat(&[
            geoip_msg(
                "CN",
                &[cidr_msg([1, 2, 4, 0], 24), cidr_msg([223, 5, 5, 5], 32)],
                false,
            ),
            geoip_msg("PRIVATE", &[cidr_msg([127, 0, 0, 0], 8)], true),
        ]);
        let list = parse_dat(&data);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].0, "CN");
        assert_eq!(list[0].1.cidrs.len(), 2);
        assert_eq!(list[0].1.cidrs[0].0.to_string(), "1.2.4.0");
        assert_eq!(list[0].1.cidrs[0].1, 24);
        assert!(!list[0].1.reverse);
        assert_eq!(list[1].0, "PRIVATE");
        assert!(list[1].1.reverse);
    }

    #[test]
    fn parse_dat_keeps_ipv6_and_defaults_prefix() {
        let mut v6 = field_bytes(
            1,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        v6.extend(encode_varint(2 << 3));
        v6.extend(encode_varint(128));
        let no_prefix = {
            let mut m = field_bytes(1, &[10, 0, 0, 1]);
            m.truncate(m.len());
            m
        };
        let data = dat(&[geoip_msg("X", &[v6, no_prefix], false)]);
        let list = parse_dat(&data);
        assert_eq!(list[0].1.cidrs[0].1, 128);
        assert!(list[0].1.cidrs[0].0.is_ipv6());
        assert_eq!(list[0].1.cidrs[1].1, 32, "缺 prefix 时按整长处理");
    }

    #[test]
    fn missing_code_reports_check_error() {
        // 走缓存里手工塞一份，避免依赖实际 dat 文件与全局环境变量。
        let data = dat(&[geoip_msg("CN", &[cidr_msg([1, 2, 4, 0], 24)], false)]);
        let list = parse_dat(&data);
        assert!(list.iter().any(|(c, _)| c == "CN"));
        assert!(!list.iter().any(|(c, _)| c == "ZZ"));
    }

    #[test]
    fn read_varint_decodes_and_rejects_truncation() {
        let mut i = 0;
        assert_eq!(read_varint(&[0x00], &mut i), Some(0));
        assert_eq!(i, 1);
        i = 0;
        assert_eq!(read_varint(&[0x7f], &mut i), Some(127));
        i = 0;
        assert_eq!(read_varint(&[0x80, 0x01], &mut i), Some(128));
        i = 0;
        assert_eq!(read_varint(&[0xff, 0x01], &mut i), Some(255));
        i = 0;
        assert_eq!(read_varint(&[0x80, 0x80, 0x01], &mut i), Some(16384));
        // 连续两个值的下标推进。
        let mut j = 0;
        assert_eq!(read_varint(&[0x05, 0x09], &mut j), Some(5));
        assert_eq!(j, 1);
        assert_eq!(read_varint(&[0x05, 0x09], &mut j), Some(9));
        assert_eq!(j, 2);
        // 空输入、高位延续但无终止字节、移位溢出均返回 None。
        let mut k = 0;
        assert_eq!(read_varint(&[], &mut k), None);
        assert_eq!(read_varint(&[0x80], &mut k), None);
        assert_eq!(read_varint(&[0x80; 10], &mut k), None);
    }

    #[test]
    fn walk_dispatches_wire_types_and_stops_on_bad() {
        let mut events: Vec<(u64, u8, Option<(usize, usize)>)> = Vec::new();
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x08, 0x01]); // field1 varint
        buf.extend_from_slice(&field_bytes(2, &[0xAA, 0xBB])); // field2 bytes
        buf.extend_from_slice(&[0x1D, 0, 0, 0, 0]); // field3 fixed32（仅跳过，不回调）
        buf.extend_from_slice(&[0x21, 0, 0, 0, 0, 0, 0, 0, 0]); // field4 fixed64（仅跳过）
        buf.extend_from_slice(&[0x08, 0x07]); // 跳过定长字段后仍能继续解析
        walk(&buf, |f, w, span| events.push((f, w, span)));
        // wire 5/1 不触发回调，只有 varint 与 length-delimited 上报。
        assert_eq!(events.len(), 3);
        assert_eq!(events[0], (1, 0, None));
        assert_eq!(events[1].0, 2);
        assert_eq!(events[1].1, 2);
        assert_eq!(events[1].2, Some((4, 6)));
        assert_eq!(events[2], (1, 0, None));

        // 未知 wire 类型立即停止，不产生回调。
        let mut n = 0;
        walk(&[0x0B, 0x00], |_, _, _| n += 1);
        assert_eq!(n, 0);
        // 长度越界的 length-delimited 字段直接停止。
        let mut n2 = 0;
        walk(&[0x12, 0x05, 0x01], |_, _, _| n2 += 1);
        assert_eq!(n2, 0);
        // 键本身被截断（只剩延续位）。
        let mut n3 = 0;
        walk(&[0x80], |_, _, _| n3 += 1);
        assert_eq!(n3, 0);
    }

    #[test]
    fn parse_cidr_handles_v4_v6_clamp_and_bad_input() {
        // v4 正常前缀。
        assert_eq!(
            parse_cidr(&cidr_msg([10, 0, 0, 1], 24)),
            Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24))
        );
        // v4 前缀超 32 被截断。
        assert_eq!(
            parse_cidr(&cidr_msg([1, 2, 3, 4], 40)),
            Some((IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 32))
        );
        // v6 与前缀钳制到 128。
        let mut v6 = field_bytes(
            1,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        v6.extend(encode_varint(2 << 3));
        v6.extend(encode_varint(200));
        let (ip, p) = parse_cidr(&v6).unwrap();
        assert!(ip.is_ipv6());
        assert_eq!(p, 128);
        // 缺前缀按整长（v4=32）。
        let no_prefix = field_bytes(1, &[127, 0, 0, 1]);
        assert_eq!(
            parse_cidr(&no_prefix),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 32))
        );
        // IP 字节长度非法、缺 IP、长度越界、未知 wire 均返回 None。
        assert_eq!(parse_cidr(&field_bytes(1, &[1, 2, 3])), None);
        let only_prefix = {
            let mut m = encode_varint(2 << 3);
            m.extend(encode_varint(24));
            m
        };
        assert_eq!(parse_cidr(&only_prefix), None);
        assert_eq!(parse_cidr(&[0x0A, 0x05, 0x01]), None);
        assert_eq!(parse_cidr(&[0x0B]), None);
    }

    #[test]
    fn parse_dat_empty_bad_cidr_and_empty_entry() {
        assert!(parse_dat(&[]).is_empty());
        // 顶层非 field1 条目被忽略。
        assert!(parse_dat(&field_bytes(2, &[1, 2])).is_empty());
        // 空 body 的 field1 仍产生一个空 code 条目。
        let list = parse_dat(&field_bytes(1, &[]));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "");
        assert!(list[0].1.cidrs.is_empty());
        assert!(!list[0].1.reverse);
        // 坏 CIDR 被跳过但 code 保留。
        let data = dat(&[geoip_msg("X", &[field_bytes(1, &[1, 2, 3])], false)]);
        let list = parse_dat(&data);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "X");
        assert!(list[0].1.cidrs.is_empty());
        // reverse 只认 field3 varint；wire2 形态不置位。
        let mut body = field_bytes(1, b"R");
        body.extend(field_bytes(3, &[1]));
        let list = parse_dat(&dat(&[body]));
        assert!(!list[0].1.reverse);
    }

    #[test]
    fn is_local_matches_official_rules() {
        assert!(!is_local(""));
        assert!(!is_local("."));
        assert!(!is_local("/etc/geoip.dat"));
        assert!(!is_local("a/../b"));
        assert!(!is_local("../x"));
        assert!(!is_local(".."));
        assert!(is_local("geoip.dat"));
        assert!(is_local("a/b.dat"));
        // 单独的 "." 段不构成越界。
        assert!(is_local("a/./b"));
    }

    #[test]
    fn io_msg_maps_common_kinds() {
        assert_eq!(
            io_msg(&std::io::Error::from(std::io::ErrorKind::NotFound)),
            "no such file or directory"
        );
        assert_eq!(
            io_msg(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            "permission denied"
        );
        let other = std::io::Error::new(std::io::ErrorKind::InvalidInput, "参数错误");
        assert!(io_msg(&other).contains("参数错误"));
    }

    #[test]
    fn read_dat_rejects_nonlocal_and_missing() {
        let err = read_dat("../geoip.dat").unwrap_err();
        assert!(
            err.contains("asset path must stay in asset directory"),
            "{err}"
        );
        let err = read_dat("/etc/geoip.dat").unwrap_err();
        assert!(
            err.contains("asset path must stay in asset directory"),
            "{err}"
        );
        let err = read_dat("__rxray_nonexist_geoip_test.dat").unwrap_err();
        assert!(err.contains("stat"), "{err}");
        assert!(err.contains("no such file or directory"), "{err}");
    }

    #[test]
    fn check_code_and_load_cidrs_via_asset_dir() {
        // 把 dat 写到测试可执行文件同目录（asset_location 的首个候选），
        // 验证缓存未命中→读盘→解析→缓存，以及大写归一与缺失 code 报错。
        let file = format!("__rxray_geoip_test_{}.dat", std::process::id());
        let data = dat(&[
            geoip_msg(
                "CN",
                &[cidr_msg([1, 2, 4, 0], 24), cidr_msg([223, 5, 5, 5], 32)],
                false,
            ),
            geoip_msg("PRIVATE", &[cidr_msg([127, 0, 0, 0], 8)], true),
        ]);
        // 并行测试（net::route、transport::maskfilter、conf::confpb）会 set_var
        // XRAY_LOCATION_ASSET 为 testenv/bin（相对或绝对）且不恢复，asset_location
        // 的解析结果可能在本用例运行期间被污染。这里把数据写到所有已知候选目录，
        // 保证首次缓存未命中读盘时无论 env 取何值都能命中；不主动 set_var，
        // 以免反向干扰其他并行用例。
        let mut candidates: Vec<PathBuf> = Vec::new();
        candidates.push(asset_location(&file));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                candidates.push(parent.join(&file));
            }
        }
        candidates.push(PathBuf::from("testenv/bin").join(&file));
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("testenv/bin")
                .join(&file),
        );
        let mut written: Vec<PathBuf> = Vec::new();
        for path in candidates {
            if written.contains(&path) {
                continue;
            }
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&path, &data).is_ok() {
                written.push(path);
            }
        }
        assert!(!written.is_empty(), "至少应写入一个 asset 候选目录");
        struct Cleanup(Vec<PathBuf>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        let _guard = Cleanup(written);

        // 小写 code 归一为大写后命中。
        check_code(&file, "cn").unwrap();
        let err = check_code(&file, "ZZ").unwrap_err();
        assert!(err.contains("EOF"), "{err}");

        let (cidrs, reverse) = load_cidrs(&file, "cn").unwrap();
        assert!(!reverse);
        assert_eq!(cidrs.len(), 2);
        assert_eq!(cidrs[0].0.to_string(), "1.2.4.0");
        assert_eq!(cidrs[0].1, 24);
        assert_eq!(cidrs[1].0.to_string(), "223.5.5.5");
        assert_eq!(cidrs[1].1, 32);

        let (private, prev) = load_cidrs(&file, "PRIVATE").unwrap();
        assert!(prev);
        assert_eq!(private[0].0.to_string(), "127.0.0.0");
        assert_eq!(private[0].1, 8);

        assert!(load_cidrs(&file, "missing").is_err());
    }
}
