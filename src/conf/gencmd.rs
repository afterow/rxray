//! 官方 CLI 的生成器类命令：`uuid` / `x25519` / `wg` / `mlkem768` / `mldsa65` /
//! `vlessenc` / `base64`。
//!
//! 全部对齐 `/home/user/ref/xray-core-26.11.9/main/commands/all` 的实现口径：
//! 输出行、编码方式（RawURL / Std）、种子长度校验与错误文案都按官方逐字复现，
//! 便于用同一种子做逐字节对比。

use crate::app::cli::{flag_err, undefined_flag, unknown_command_err, usage_error, with_usage};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;

/// Go 的 `base64` 解码器**不检查**最后一个字符的多余填充位，本仓 `base64` crate 的预设引擎
/// 默认严格拒绝（`"a"*43`、`"-"*43` 这类长度合法但末字符低位非零的输入）。生成器命令要与
/// 官方逐字一致，所以解码统一走这两个宽容引擎；编码仍用原预设（padding 形态不变）。
const LENIENT_RAWURL: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);
const LENIENT_STD: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
        .with_decode_allow_trailing_bits(true),
);
use sha1::Digest as _;

/// 官方 `common/uuid` 的 nil 命名空间：UUIDv5 用它和输入串做 SHA-1。
const NIL_UUID: [u8; 16] = [0u8; 16];

fn random64() -> [u8; 64] {
    use rand::RngCore as _;
    let mut seed = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut seed[..]);
    seed
}

pub(crate) fn fmt_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// UUIDv5（SHA-1，nil 命名空间）：SHA1(16 字节零 || 名字) 取前 16 字节并置版本/variant 位。
pub(crate) fn uuid_v5_nil(name: &str) -> [u8; 16] {
    let mut h = sha1::Sha1::new();
    h.update(NIL_UUID);
    h.update(name.as_bytes());
    let d = h.finalize();
    let mut u = [0u8; 16];
    u.copy_from_slice(&d[..16]);
    u[6] = (u[6] & 0x0f) | 0x50;
    u[8] = (u[8] & 0x3f) | 0x80;
    u
}

/// 官方 ASCII 大小写不敏感地解析 UUID 文本：8-4-4-4-12 十六进制分组。
fn parse_uuid_text(text: &str) -> Option<[u8; 16]> {
    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let mut rest = text;
    let mut out = [0u8; 16];
    let mut off = 0usize;
    for (idx, group) in GROUPS.iter().enumerate() {
        if idx > 0 && rest.starts_with('-') {
            rest = &rest[1..];
        }
        if rest.len() < *group {
            return None;
        }
        let (head, tail) = rest.split_at(*group);
        for k in 0..group / 2 {
            let hi = head.as_bytes()[k * 2];
            let lo = head.as_bytes()[k * 2 + 1];
            let hv = (hi as char).to_digit(16)? as u8;
            let lv = (lo as char).to_digit(16)? as u8;
            out[off + k] = (hv << 4) | lv;
        }
        off += group / 2;
        rest = tail;
    }
    Some(out)
}

/// 官方 `xray uuid [-i "example"]`：
/// 无 `-i` 出 UUIDv4；1..=30 字节输入按 UUIDv5（SHA-1，nil 命名空间）派生；超长回错误文案。
pub fn cmd_uuid(input: &str) -> String {
    if input.is_empty() {
        let mut b: [u8; 16] = rand::random();
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        return fmt_uuid(&b);
    }
    let len = input.len();
    if len > 30 {
        return "Input must be within 30 bytes.".to_string();
    }
    // 32..=36 字节是合法 UUID 文本，直接解析；其余按 UUIDv5 派生。
    if (32..=36).contains(&len) {
        if let Some(u) = parse_uuid_text(input) {
            return fmt_uuid(&u);
        }
    }
    fmt_uuid(&uuid_v5_nil(input))
}

/// 官方 `genCurve25519`：先按 cr.yp.to/ecdh.html 规则做钳位，再由私钥求公钥，
/// `Hash32` 是公钥的 BLAKE3。
fn curve25519_pair(private: [u8; 32]) -> (x25519_dalek::StaticSecret, [u8; 32], [u8; 32]) {
    let mut p = private;
    p[0] &= 248;
    p[31] &= 127;
    p[31] |= 64;
    let secret = x25519_dalek::StaticSecret::from(p);
    let public = x25519_dalek::PublicKey::from(&secret);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(blake3::hash(public.as_bytes()).as_bytes());
    (secret, public.to_bytes(), hash)
}

/// 与 `curve25519_encoding` 同口径的宽容解码器（Go 不校验末尾填充位）。
fn curve25519_decoder(std: bool) -> &'static GeneralPurpose {
    if std {
        &LENIENT_STD
    } else {
        &LENIENT_RAWURL
    }
}

fn curve25519_encoding(std: bool) -> &'static base64::engine::GeneralPurpose {
    // 官方：`--std-encoding`（或 `wg` 固定）用 StdEncoding，其余 RawURLEncoding。
    if std {
        &STANDARD
    } else {
        &URL_SAFE_NO_PAD
    }
}

/// 官方 `xray x25519 [-i "<RawURL 私钥>"] [--std-encoding]`。
pub fn cmd_x25519(std_encoding: bool, input: &str) -> String {
    let enc = curve25519_encoding(std_encoding);
    let private = if input.is_empty() {
        rand::random::<[u8; 32]>()
    } else {
        match curve25519_decoder(std_encoding).decode(input) {
            Ok(v) if v.len() == 32 => {
                let mut p = [0u8; 32];
                p.copy_from_slice(&v);
                p
            }
            _ => return "Invalid length of X25519 private key.".to_string(),
        }
    };
    let (secret, public, hash) = curve25519_pair(private);
    format!(
        "PrivateKey: {}\nPassword (PublicKey): {}\nHash32: {}",
        enc.encode(secret.to_bytes()),
        enc.encode(public),
        enc.encode(hash)
    )
}

/// 官方 `xray wg [-i "<Std 私钥>"]`：与 x25519 同一套算法，输出固定 StdEncoding。
pub fn cmd_wg(input: &str) -> String {
    cmd_x25519(true, input)
}

/// ML-KEM-768 的确定性密钥派生（FIPS 203：种子 = d ‖ z，各 32 字节）。
fn mlkem768_from_seed(seed: [u8; 64]) -> (Vec<u8>, [u8; 32]) {
    use ml_kem::{KemCore as _, MlKem768};
    let d = ml_kem::B32::from(<[u8; 32]>::try_from(&seed[..32]).unwrap());
    let z = ml_kem::B32::from(<[u8; 32]>::try_from(&seed[32..]).unwrap());
    let (_dk, ek) = MlKem768::generate_deterministic(&d, &z);
    use ml_kem::EncodedSizeUser as _;
    let client = ek.as_bytes().to_vec();
    let hash = *blake3::hash(&client).as_bytes();
    (client, hash)
}

/// 官方 `xray mlkem768 [-i "<64 字节种子，RawURL>"]`。
pub fn cmd_mlkem768(input: &str) -> String {
    let seed = if input.is_empty() {
        random64()
    } else {
        match LENIENT_RAWURL.decode(input) {
            Ok(v) if v.len() == 64 => {
                let mut s = [0u8; 64];
                s.copy_from_slice(&v);
                s
            }
            _ => return "Invalid length of ML-KEM-768 seed.".to_string(),
        }
    };
    let (client, hash) = mlkem768_from_seed(seed);
    format!(
        "Seed: {}\nClient: {}\nHash32: {}",
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(client),
        URL_SAFE_NO_PAD.encode(hash)
    )
}

/// 官方 `xray mldsa65 [-i "<32 字节种子，RawURL>"]`。
pub fn cmd_mldsa65(input: &str) -> String {
    use ml_dsa::signature::Keypair as _;
    use ml_dsa::{MlDsa65, Seed, SigningKey};
    let seed = if input.is_empty() {
        rand::random::<[u8; 32]>()
    } else {
        match LENIENT_RAWURL.decode(input) {
            Ok(v) if v.len() == 32 => {
                let mut s = [0u8; 32];
                s.copy_from_slice(&v);
                s
            }
            _ => return "Invalid length of ML-DSA-65 seed.".to_string(),
        }
    };
    let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
    let verify = key.verifying_key().encode();
    format!(
        "Seed: {}\nVerify: {}",
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(verify)
    )
}

/// 官方 `xray vlessenc`：成对输出 X25519 与 ML-KEM-768 两种认证方式的
/// `decryption` / `encryption` 配置串。
pub fn cmd_vlessenc() -> String {
    let (secret, public, _) = curve25519_pair(rand::random::<[u8; 32]>());
    let server_key = URL_SAFE_NO_PAD.encode(secret.to_bytes());
    let client_key = URL_SAFE_NO_PAD.encode(public);

    let seed = random64();
    let (client_pq, _) = mlkem768_from_seed(seed);

    let dec_x = format!("mlkem768x25519plus.native.600s.{server_key}");
    let enc_x = format!("mlkem768x25519plus.native.0rtt.{client_key}");
    let dec_pq = format!(
        "mlkem768x25519plus.native.600s.{}",
        URL_SAFE_NO_PAD.encode(seed)
    );
    let enc_pq = format!(
        "mlkem768x25519plus.native.0rtt.{}",
        URL_SAFE_NO_PAD.encode(&client_pq)
    );
    format!(
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.\n\n\
         Authentication: X25519, not Post-Quantum\n\
         \"decryption\": \"{dec_x}\"\n\
         \"encryption\": \"{enc_x}\"\n\n\
         Authentication: ML-KEM-768, Post-Quantum\n\
         \"decryption\": \"{dec_pq}\"\n\
         \"encryption\": \"{enc_pq}\""
    )
}

/// 官方 `common/base64` 的两个前缀。
const B64_PREFIX: &str = "base64:";
const B64_GZIP_PREFIX: &str = "base64+gzip:";

fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).map_err(|e| e.to_string())?;
    enc.finish().map_err(|e| e.to_string())
}

/// 官方 `common/base64.Decode` 的 gzip 分支错误链：
/// `failed to decode input: common/base64: failed to decompress gzip > <Go gzip 错误>`。
/// Go 的 `gzip.NewReader` 对空输入报 `EOF`，对截断报 `unexpected EOF`，
/// magic 错报 `gzip: invalid header`；Rust flate2 的文案需要逐条映射。
fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::read::GzDecoder;
    use std::io::Read as _;
    let wrap = |msg: &str| {
        format!("failed to decode input: common/base64: failed to decompress gzip > {msg}")
    };
    if data.is_empty() {
        return Err(wrap("EOF"));
    }
    let mut out = Vec::new();
    GzDecoder::new(data).read_to_end(&mut out).map_err(|e| {
        let msg = e.to_string();
        let go = if msg.contains("unexpected end of file") {
            "unexpected EOF"
        } else if msg.contains("invalid gzip header") || msg.contains("corrupt deflate stream") {
            "gzip: invalid header"
        } else {
            msg.as_str()
        };
        wrap(go)
    })?;
    Ok(out)
}

/// 官方 `xray base64 encode [-gzip] <input-file | - | stdin:>`。
pub fn cmd_base64_encode(input: &[u8], gzip: bool) -> Result<String, String> {
    if gzip {
        let body = gzip_compress(input)?;
        Ok(format!("{B64_GZIP_PREFIX}{}", STANDARD.encode(body)))
    } else {
        Ok(format!("{B64_PREFIX}{}", STANDARD.encode(input)))
    }
}

/// 官方 `xray base64 decode [-gzip] <value | - | stdin:>`。
pub fn cmd_base64_decode(value: &str, gzip: bool) -> Result<Vec<u8>, String> {
    let mut text = value.trim().to_string();
    let gz = if let Some(rest) = text.strip_prefix(B64_GZIP_PREFIX) {
        text = rest.to_string();
        true
    } else {
        if let Some(rest) = text.strip_prefix(B64_PREFIX) {
            text = rest.to_string();
        }
        gzip
    };
    let raw = match LENIENT_STD.decode(&text) {
        Ok(v) => v,
        Err(_) => {
            // 官方 `base64.StdEncoding.DecodeString` 失败时由 `common/base64.Decode`
            // 包成 `failed to decode base64`，`.Base(err)` 追加 Go 的
            // `illegal base64 data at input byte N`（N 是 Go 解码器算出的位置）。
            let idx = crate::app::validate::go_b64_corrupt_index(text.as_bytes(), false, true)
                .unwrap_or(0);
            return Err(format!(
                "failed to decode input: common/base64: failed to decode base64 > \
illegal base64 data at input byte {idx}"
            ));
        }
    };
    if gz {
        gzip_decompress(&raw)
    } else {
        Ok(raw)
    }
}

/// 官方 `xray base64 encode` / `xray base64 decode` 的 usage 行（`flag` 报错时逐字打印）。
const B64_ENCODE_USAGE: &str = "xray base64 encode [-gzip] <input-file | - | stdin:>";
const B64_DECODE_USAGE: &str = "xray base64 decode [-gzip] <value | - | stdin:> [output-file]";

fn base64_usage_line(sub: &str) -> &'static str {
    if sub == "decode" {
        B64_DECODE_USAGE
    } else {
        B64_ENCODE_USAGE
    }
}

/// 官方 `xray base64 <encode|decode>` 的 CLI 入口：文件 / `-` / `stdin:` 三种输入，
/// decode 可选输出文件（`-` 表示 stdout），错误文案与官方 `base.Fatalf` 一致。
pub fn run_base64_cli(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first() else {
        // 官方：裸 `xray base64` 把完整 usage 打到 stderr，rc=2。
        return Err(crate::cmdhelp::help_for(&["base64".to_string()])
            .unwrap_or_default()
            .to_string());
    };
    let path = format!("base64 {sub}");
    let line = base64_usage_line(sub);
    with_usage(run_base64_sub(args, sub, line), &path, line)
}

fn run_base64_sub(args: &[String], sub: &str, line: &str) -> Result<(), String> {
    use std::io::Read as _;
    let mut gzip = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        // Go `flag`：`--` 被消费后剩余全算位置参数；`-` 或首个非 flag 参数起停止解析，
        // 之后的 `-gzip` 也变成位置参数（`base64 encode f -gzip` 因此是「参数过多」）。
        if a == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a == "-" || !a.starts_with('-') {
            positional.extend(args[i..].iter().cloned());
            break;
        }
        if let Some(v) = a
            .strip_prefix("-gzip=")
            .or_else(|| a.strip_prefix("--gzip="))
        {
            gzip = match v {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
                "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
                _ => {
                    return Err(flag_err(
                        &format!("base64 {sub}"),
                        line,
                        format!("invalid boolean value {v:?} for -gzip: parse error"),
                    ))
                }
            };
            i += 1;
            continue;
        }
        match a {
            "-gzip" | "--gzip" => gzip = true,
            other if crate::app::cli::is_help_flag(other) => {
                return Err(usage_error(&format!("base64 {sub}"), line))
            }
            other => {
                return Err(flag_err(
                    &format!("base64 {sub}"),
                    line,
                    undefined_flag(other),
                ))
            }
        }
        i += 1;
    }
    match sub {
        "encode" => {
            if positional.len() != 1 {
                return Err(usage_error(&format!("base64 {sub}"), line));
            }
            let src = &positional[0];
            let data = if src == "-" || src == "stdin:" {
                let mut buf = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("failed to read input: {e}"))?;
                buf
            } else {
                std::fs::read(src).map_err(|e| {
                    format!(
                        "failed to read input: {}",
                        crate::app::cli::go_path_error("open", src, &e)
                    )
                })?
            };
            let value = cmd_base64_encode(&data, gzip)?;
            println!("{value}");
            Ok(())
        }
        "decode" => {
            if positional.is_empty() || positional.len() > 2 {
                return Err(usage_error(&format!("base64 {sub}"), line));
            }
            let value = if positional[0] == "-" || positional[0] == "stdin:" {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read input: {e}"))?;
                buf
            } else {
                positional[0].clone()
            };
            let data = cmd_base64_decode(&value, gzip)?;
            if positional.len() == 2 && positional[1] != "-" {
                std::fs::write(&positional[1], &data).map_err(|e| {
                    format!(
                        "failed to write decoded output: {}",
                        crate::app::cli::go_path_error("open", &positional[1], &e)
                    )
                })?;
            } else {
                use std::io::Write as _;
                std::io::stdout()
                    .write_all(&data)
                    .map_err(|e| format!("failed to write decoded output: {e}"))?;
            }
            Ok(())
        }
        other => Err(unknown_command_err(
            &format!("base64 {other}"),
            Some("base64"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v5_matches_official_reference() {
        // 官方 `xray uuid -i example` 的固定输出。
        assert_eq!(cmd_uuid("example"), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");
    }

    #[test]
    fn uuid_long_input_is_rejected() {
        assert_eq!(
            cmd_uuid("0123456789012345678901234567890"),
            "Input must be within 30 bytes."
        );
    }

    #[test]
    fn uuid_v4_has_version_and_variant_bits() {
        let s = cmd_uuid("");
        let bytes: Vec<u8> = s
            .split('-')
            .flat_map(|g| {
                (0..g.len() / 2).map(move |i| u8::from_str_radix(&g[i * 2..i * 2 + 2], 16).unwrap())
            })
            .collect();
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes[6] & 0xf0, 0x40);
        assert_eq!(bytes[8] & 0xc0, 0x80);
    }

    #[test]
    fn x25519_matches_official_reference() {
        let out = cmd_x25519(false, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(
            out,
            "PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA\n\
             Password (PublicKey): L-V9o0fNYkMVKNqsX7spBzD_9oSvxM_C7ZCZX1jLO3Q\n\
             Hash32: 6nB1sbaVXtdUHujY77u5oLQyfgaYwZjur4N-Wog1ifk"
        );
    }

    #[test]
    fn wg_matches_official_reference() {
        let out = cmd_wg("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=");
        assert_eq!(
            out,
            "PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=\n\
             Password (PublicKey): L+V9o0fNYkMVKNqsX7spBzD/9oSvxM/C7ZCZX1jLO3Q=\n\
             Hash32: 6nB1sbaVXtdUHujY77u5oLQyfgaYwZjur4N+Wog1ifk="
        );
    }

    /// Go 的 `base64` 解码器不校验最后一个字符的多余填充位，官方因此接受
    /// `"a"*43` / `"-"*43` 这类末字符低位非零的私钥；本仓曾因预设引擎严格而误报。
    #[test]
    fn base64_decoders_allow_trailing_bits_like_go() {
        for last in ["a", "-", "_", "A"] {
            let key = last.repeat(43);
            assert_eq!(
                curve25519_decoder(false).decode(&key).map(|v| v.len()),
                Ok(32),
                "{key} 应能被 RawURL 宽容引擎解出 32 字节"
            );
        }
        // 长度不足仍然解不出来，错误文案保持官方口径。
        assert_eq!(
            cmd_x25519(false, "a"),
            "Invalid length of X25519 private key."
        );
        // 语义等价的官方真值：`"a"*43` 的这个私钥/KEX 输出必须逐字一致。
        assert_eq!(
            cmd_x25519(false, &"a".repeat(43)),
            "PrivateKey: aKaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaWY\n\
             Password (PublicKey): HKY7yrf0fuomux1C1f18CuL9BsHbzwe7LcHB-zuwRCE\n\
             Hash32: bFlRXFdN5PRR7HzCmF60MNuWu5Jt-8BDjYMTXsg4YJQ"
        );
        assert_eq!(
            cmd_x25519(false, &"-".repeat(43)),
            "PrivateKey: -O---------------------------------------28\n\
             Password (PublicKey): EY3iC3EHuBTiOjdG5XrmnVaH6Jp_vWZzjpvAM-p8XmQ\n\
             Hash32: D_6SgiKwJgsLQxJeUP3ap5fF2rEJcEG_d4_MTA6Vkt8"
        );
    }

    #[test]
    fn x25519_rejects_bad_private_key_length() {
        assert_eq!(
            cmd_x25519(false, "AAAA"),
            "Invalid length of X25519 private key."
        );
    }

    #[test]
    fn mlkem768_matches_official_reference() {
        let seed = URL_SAFE_NO_PAD.encode([0u8; 64]);
        let out = cmd_mlkem768(&seed);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("Seed: AAAA"));
        // 官方输出的固定 Hash32。
        assert_eq!(
            lines[2],
            "Hash32: 7TZurzrhSyVWKV0uGc6_8I_4gofCOMBkdzsM88w4opw"
        );
        // ML-KEM-768 封装公钥固定 1184 字节。
        let client = lines[1].trim_start_matches("Client: ");
        assert_eq!(URL_SAFE_NO_PAD.decode(client).unwrap().len(), 1184);
    }

    #[test]
    fn mldsa65_seed_path_is_deterministic() {
        let seed = URL_SAFE_NO_PAD.encode([0u8; 32]);
        let a = cmd_mldsa65(&seed);
        let b = cmd_mldsa65(&seed);
        assert_eq!(a, b);
        let lines: Vec<&str> = a.lines().collect();
        assert_eq!(lines[0], format!("Seed: {seed}"));
        // ML-DSA-65 公钥固定 1952 字节。
        let verify = lines[1].trim_start_matches("Verify: ");
        assert_eq!(URL_SAFE_NO_PAD.decode(verify).unwrap().len(), 1952);
    }

    #[test]
    fn mlkem768_and_mldsa65_reject_bad_seed() {
        assert_eq!(cmd_mlkem768("AAAA"), "Invalid length of ML-KEM-768 seed.");
        assert_eq!(cmd_mldsa65("AAAA"), "Invalid length of ML-DSA-65 seed.");
    }

    #[test]
    fn vlessenc_emits_both_authentication_modes() {
        let out = cmd_vlessenc();
        assert!(out.contains("Authentication: X25519, not Post-Quantum"));
        assert!(out.contains("Authentication: ML-KEM-768, Post-Quantum"));
        assert_eq!(out.matches("mlkem768x25519plus.native.600s.").count(), 2);
        assert_eq!(out.matches("mlkem768x25519plus.native.0rtt.").count(), 2);
    }

    #[test]
    fn base64_roundtrip_plain_and_gzip() {
        let plain = cmd_base64_encode(b"x", false).unwrap();
        assert_eq!(plain, "base64:eA==");
        assert_eq!(cmd_base64_decode(&plain, false).unwrap(), b"x".to_vec());

        let gz = cmd_base64_encode(b"x", true).unwrap();
        assert!(gz.starts_with(B64_GZIP_PREFIX));
        assert_eq!(cmd_base64_decode(&gz, false).unwrap(), b"x".to_vec());
        // 无前缀时也按 Std 解码；-gzip 可强制按 gzip 处理。
        let bare = gz.trim_start_matches(B64_GZIP_PREFIX);
        assert_eq!(cmd_base64_decode(bare, true).unwrap(), b"x".to_vec());
    }

    #[test]
    fn parse_uuid_text_parses_groups_case_insensitive() {
        // 标准带连字符 UUID（大写）。
        let u = parse_uuid_text("12345678-90AB-CDEF-1234-567890ABCDEF").unwrap();
        assert_eq!(
            u,
            [
                0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x90, 0xAB,
                0xCD, 0xEF
            ]
        );
        // 小写与无连字符的 32 位 hex 也接受。
        let lower = parse_uuid_text("12345678-90ab-cdef-1234-567890abcdef").unwrap();
        assert_eq!(lower, u);
        let compact = parse_uuid_text("1234567890abcdef1234567890abcdef").unwrap();
        assert_eq!(compact, u);
    }

    #[test]
    fn parse_uuid_text_rejects_malformed() {
        // 长度不足。
        assert!(parse_uuid_text("12345678-90AB-CDEF-1234").is_none());
        // 非法 hex 字符。
        assert!(parse_uuid_text("12345678-90AB-CDEF-1234-567890ABCDEG").is_none());
        // 分组长度错误（末组少一位）。
        assert!(parse_uuid_text("12345678-90AB-CDEF-1234-567890ABCDE").is_none());
        // 空串。
        assert!(parse_uuid_text("").is_none());
        // 实现按固定 5 组读取，尾部多余字符被忽略（不报错），此处固化该行为。
        let trailing = parse_uuid_text("12345678-90AB-CDEF-1234-567890ABCDEF0").unwrap();
        assert_eq!(
            trailing,
            [
                0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x90, 0xAB,
                0xCD, 0xEF
            ]
        );
    }

    #[test]
    fn gzip_roundtrip_and_corrupt_input() {
        let data = b"the quick brown fox jumps over the lazy dog".repeat(8);
        let compressed = gzip_compress(&data).unwrap();
        // gzip 魔数 1f 8b。
        assert_eq!(&compressed[0..2], &[0x1f, 0x8b]);
        let back = gzip_decompress(&compressed).unwrap();
        assert_eq!(back, data);

        // 空输入往返。
        let empty = gzip_compress(b"").unwrap();
        assert_eq!(gzip_decompress(&empty).unwrap(), b"");

        // 非 gzip 数据解码报错。
        assert!(gzip_decompress(b"not gzip data").is_err());
    }

    #[test]
    fn gzip_decompress_errors_follow_go_wording() {
        // 官方 `common/base64.Decode` 的 gzip 分支错误链。空输入在 Go 侧是
        // `gzip.NewReader` 返回的 `EOF`，本仓必须带完整前缀而不是裸 io 文案。
        assert_eq!(
            gzip_decompress(b""),
            Err(
                "failed to decode input: common/base64: failed to decompress gzip > EOF"
                    .to_string()
            )
        );
        // 截断的 gzip 头 → Go 的 `unexpected EOF`。
        let truncated = gzip_compress(b"hello").unwrap();
        let err = gzip_decompress(&truncated[..6]).unwrap_err();
        assert_eq!(
            err,
            "failed to decode input: common/base64: failed to decompress gzip > unexpected EOF"
        );
        // 魔数错误 → Go 的 `gzip: invalid header`。
        let err = gzip_decompress(b"not gzip data").unwrap_err();
        assert_eq!(
            err,
            "failed to decode input: common/base64: failed to decompress gzip > gzip: invalid header"
        );
    }

    #[test]
    fn base64_usage_lists_both_subcommands() {
        for line in [B64_ENCODE_USAGE, B64_DECODE_USAGE] {
            assert!(line.contains("xray base64 "), "{line}");
            assert!(line.contains("-gzip"), "{line}");
            assert!(line.contains("stdin:"), "{line}");
        }
        assert!(B64_ENCODE_USAGE.contains("encode"));
        assert!(B64_DECODE_USAGE.contains("decode"));
    }

    #[test]
    fn run_base64_cli_rejects_bad_arguments_before_io() {
        // 无子命令。
        assert!(run_base64_cli(&[]).is_err());
        // 未知子命令。
        let err = run_base64_cli(&["frobnicate".to_string()]).unwrap_err();
        assert_eq!(
            err,
            "xray base64 frobnicate: unknown command\nRun 'xray help base64' for usage."
        );
        // encode 缺输入 / 多输入。
        assert!(run_base64_cli(&["encode".to_string()]).is_err());
        assert!(run_base64_cli(&["encode".to_string(), "a".into(), "b".into()]).is_err());
        // decode 缺值 / 多输出参数。
        assert!(run_base64_cli(&["decode".to_string()]).is_err());
        assert!(
            run_base64_cli(&["decode".to_string(), "a".into(), "b".into(), "c".into()]).is_err()
        );
        // 未知 flag。
        let err =
            run_base64_cli(&["encode".to_string(), "--bogus".into(), "x".into()]).unwrap_err();
        assert_eq!(
            err,
            "flag provided but not defined: -bogus\n\
             usage: xray base64 encode [-gzip] <input-file | - | stdin:>\n\
             Run 'xray help base64 encode' for details."
        );
        // encode 仅给 -gzip 标志、无位置参数。
        assert!(run_base64_cli(&["encode".to_string(), "-gzip".to_string()]).is_err());
    }

    #[test]
    fn fmt_uuid_formats_groups_and_roundtrips() {
        // 全零字节。
        assert_eq!(fmt_uuid(&[0u8; 16]), "00000000-0000-0000-0000-000000000000");
        // 已知字节按 8-4-4-4-12 分组、小写 hex。
        let bytes = [
            0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(fmt_uuid(&bytes), "12345678-90ab-cdef-1234-567890abcdef");

        // 与 parse_uuid_text 往返：大写输入解析后格式化为小写标准形式。
        let parsed = parse_uuid_text("12345678-90AB-CDEF-1234-567890ABCDEF").unwrap();
        assert_eq!(fmt_uuid(&parsed), "12345678-90ab-cdef-1234-567890abcdef");

        // 与官方固定向量 cmd_uuid("example") 一致（cmd_uuid 内部走 fmt_uuid）。
        assert_eq!(cmd_uuid("example"), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");
    }
}

// ================================================================ 证书/密钥生成辅助（BK-1）

#[cfg(test)]
mod gencmd_keys_tests {
    use super::*;

    #[test]
    fn random64_is_full_width_and_varies() {
        let a = random64();
        let b = random64();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b, "连续两次随机种子不应相同");
        assert!(a.iter().any(|x| *x != 0));
    }

    #[test]
    fn curve25519_pair_is_deterministic_and_hashes_public() {
        let private = [42u8; 32];
        let (_s1, pub1, hash1) = curve25519_pair(private);
        let (_s2, pub2, hash2) = curve25519_pair(private);
        assert_eq!(pub1, pub2, "同一私钥必须给同一公钥");
        assert_eq!(hash1, hash2);
        assert_eq!(
            &hash1[..],
            blake3::hash(&pub1).as_bytes(),
            "hash 是公钥的 blake3"
        );

        let (_s3, pub3, _) = curve25519_pair([43u8; 32]);
        assert_ne!(pub1, pub3);
    }

    #[test]
    fn curve25519_pair_clamps_private_key() {
        // 全 0 私钥经 clamping 后首字节清低 3 位、末字节清最高位并置次高位置 1。
        let (secret, _, _) = curve25519_pair([0u8; 32]);
        let bytes = secret.to_bytes();
        assert_eq!(bytes[0] & 0b111, 0, "首字节低 3 位必须清空");
        assert_eq!(bytes[31] & 0b1000_0000, 0, "末字节最高位必须清空");
        assert_eq!(bytes[31] & 0b0100_0000, 0b0100_0000, "末字节次高位必须置 1");
    }

    #[test]
    fn curve25519_encoding_switches_alphabet_and_padding() {
        use base64::Engine as _;
        let bytes = [0xfbu8; 32];
        let std_text = curve25519_encoding(true).encode(bytes);
        let url_text = curve25519_encoding(false).encode(bytes);
        assert!(
            std_text.contains('+') || std_text.contains('/'),
            "标准表允许 +/"
        );
        assert!(
            !url_text.contains('+') && !url_text.contains('/'),
            "{url_text}"
        );
        assert!(
            url_text.contains('-') || url_text.contains('_'),
            "{url_text}"
        );
        assert_eq!(std_text.len(), 44, "标准编码带填充");
        assert_eq!(url_text.len(), 43, "RawURL 编码不带填充");
    }

    #[test]
    fn mlkem768_seed_is_deterministic() {
        let seed = [7u8; 64];
        let (client1, hash1) = mlkem768_from_seed(seed);
        let (client2, hash2) = mlkem768_from_seed(seed);
        assert_eq!(client1, client2, "同种子必须给同一封装公钥");
        assert_eq!(hash1, hash2);
        assert_eq!(&hash1[..], blake3::hash(&client1).as_bytes());
        assert_eq!(client1.len(), 1184, "ML-KEM-768 封装公钥长度");

        let (client3, _) = mlkem768_from_seed([8u8; 64]);
        assert_ne!(client1, client3);
    }
}
