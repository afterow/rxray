//! 官方 `<exec> help <command>` 的静态帮助文本。
//!
//! 内容逐字取自官方 26.11.9 的实际输出（`xray help <cmd>`），
//! 这样 `rxray help uuid` 之类的输出与官方完全一致；命令名后的
//! `xray` 字样也按官方原文保留，只在版本横幅里标明 rxray 身份。

#[allow(dead_code)]
const H_RUN: &str = r#"usage: xray run [-c config.json] [-confdir dir]

Run Xray with config, the default command.

The -config=file, -c=file flags set the config files for
Xray. Multiple assign is accepted.

The -confdir=dir flag sets a dir with multiple json config

The -format=json flag sets the format of config files.
Default "auto".

The -test flag tells Xray to test config files only,
without launching the server.

The -dump flag tells Xray to print the merged config.
"#;

#[allow(dead_code)]
const H_VERSION: &str = r#"usage: xray version

Version prints the build information for Xray executables.
"#;

#[allow(dead_code)]
const H_BASE64: &str = r#"xray base64 provides tools to encode and decode arbitrary bytes.

Usage:

	xray base64 <command> [arguments]

The commands are:

	encode       Encode as Base64
	decode       Decode Base64

Use "xray help base64 <command>" for more information about a command.
"#;

#[allow(dead_code)]
const H_BASE64_ENCODE: &str = r#"usage: xray base64 encode [-gzip] <input-file | - | stdin:>

Encode input-file as Base64 with the base64: prefix.
Pass "-" or "stdin:" to read stdin.
Use -gzip to compress and output base64+gzip:.

Examples:

	xray base64 encode input.bin
	xray base64 encode -gzip input.bin
"#;

#[allow(dead_code)]
const H_BASE64_DECODE: &str = r#"usage: xray base64 decode [-gzip] <value | - | stdin:> [output-file]

Decode a Base64 value, or pass "-" or "stdin:" to read stdin.
Write to output-file, or stdout if omitted.
Accepts base64:, base64+gzip:, or no prefix; gzip is enabled by base64+gzip: or -gzip.

Examples:

	xray base64 decode eA== out.bin
	xray base64 decode -gzip H4sIAAAAAAAC/6sAAIMW3IwBAAAA out.bin
"#;

#[allow(dead_code)]
const H_CONVERT: &str = r#"xray convert provides tools to convert config.

Usage:

	xray convert <command> [arguments]

The commands are:

	pb           Convert multiple json configs to protobuf
	json         Convert typedMessage to json

Use "xray help convert <command>" for more information about a command.
"#;

#[allow(dead_code)]
const H_CONVERT_PB: &str = r#"usage: xray convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ...

Convert multiple configs to ProtoBuf. JSON, YAML and TOML can be used.

Arguments:

	-o file, -outpbfile file
		Write the ProtoBuf output (eg. mix.pb) to specified file location.

	-d, -debug
		Show mix.pb as JSON format.
		FOR DEBUGGING ONLY!
		DO NOT PASS THIS OUTPUT TO XRAY-CORE!

	-t, -type
		Inject type information into debug output.

Examples:

    xray convert pb -outpbfile output.pb config.json c1.json c2.json c3.json
    xray convert pb -debug mix.pb
"#;

#[allow(dead_code)]
const H_CONVERT_JSON: &str = r#"usage: xray convert json [-type] [stdin:] [typedMessage file] 

Convert ONE typedMessage to json.

Where typedMessage file need to be in the following format:

{
  "type": "xray.proxy.shadowsocks.Account",
  "value": "CgMxMTEQBg=="
}

Arguments:

	-t, -type
		Inject type infomation.

Examples:

    xray convert json user.tmsg
"#;

#[allow(dead_code)]
const H_TLS: &str = r#"xray tls provides tools for TLS.

Usage:

	xray tls <command> [arguments]

The commands are:

	cert         Generate TLS certificates
	ping         Ping the domain with TLS handshake
	hash         Calculate TLS certificate hash.
	ech          Generate TLS-ECH certificates

Use "xray help tls <command>" for more information about a command.
"#;

#[allow(dead_code)]
const H_TLS_CERT: &str = r#"usage: xray tls cert [--ca] [--domain=example.com] [--expire=240h]

Generate TLS certificates.

Arguments:

	-domain=domain_name 
		The domain name for the certificate.

	-name=common_name 
		The common name for the certificate.

	-org=organization 
		The organization name for the certificate.

	-ca 
		Whether this certificate is a CA

	-json 
		The output of certificate to JSON

	-file 
		The certificate path to save.

	-expire 
		Expire time of the certificate. Default value 3 months.
"#;

#[allow(dead_code)]
const H_TLS_PING: &str = r#"usage: xray tls ping [-ip <ip>] <domain>

Ping the domain with TLS handshake.

Arguments:

	-ip
		The IP address of the domain.
"#;

#[allow(dead_code)]
const H_TLS_HASH: &str = r#"usage: xray tls hash

xray tls hash --cert <cert.pem>
	Calculate TLS certificate hash.
"#;

#[allow(dead_code)]
const H_TLS_ECH: &str = r#"usage: xray tls ech [--serverName (string)] [--pem] [-i "ECHServerKeys (base64.StdEncoding)"]

Generate TLS-ECH certificates.

Set serverName to your custom string: xray tls ech --serverName (string)
Generate into pem format: xray tls ech --pem
Restore ECHConfigs from ECHServerKeys: xray tls ech -i "ECHServerKeys (base64.StdEncoding)"
"#;

#[allow(dead_code)]
const H_UUID: &str = r#"usage: xray uuid [-i "example"]

Generate UUIDv4 or UUIDv5 (VLESS).

UUIDv4 (random): xray uuid

UUIDv5 (from input): xray uuid -i "example"
"#;

#[allow(dead_code)]
const H_X25519: &str = r#"usage: xray x25519 [-i "private key (base64.RawURLEncoding)"] [--std-encoding]

Generate key pair for X25519 key exchange (REALITY, VLESS Encryption).

Random: xray x25519

From private key: xray x25519 -i "private key (base64.RawURLEncoding)"
For Std Encoding: xray x25519 --std-encoding
"#;

#[allow(dead_code)]
const H_WG: &str = r#"usage: xray wg [-i "private key (base64.StdEncoding)"]

Generate key pair for X25519 key exchange (WireGuard).

Random: xray wg

From private key: xray wg -i "private key (base64.StdEncoding)"
"#;

#[allow(dead_code)]
const H_MLDSA65: &str = r#"usage: xray mldsa65 [-i "seed (base64.RawURLEncoding)"]

Generate key pair for ML-DSA-65 post-quantum signature (REALITY).

Random: xray mldsa65

From seed: xray mldsa65 -i "seed (base64.RawURLEncoding)"
"#;

#[allow(dead_code)]
const H_MLKEM768: &str = r#"usage: xray mlkem768 [-i "seed (base64.RawURLEncoding)"]

Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption).

Random: xray mlkem768

From seed: xray mlkem768 -i "seed (base64.RawURLEncoding)"
"#;

#[allow(dead_code)]
const H_VLESSENC: &str = r#"usage: xray vlessenc

Generate decryption/encryption json pair (VLESS Encryption).
"#;

/// 返回某条命令（可含子命令，如 `tls cert`）的帮助文本；未知返回 `None`。
pub fn help_for(path: &[String]) -> Option<&'static str> {
    if let Some(first) = path.first() {
        if first == "api" {
            return crate::cmdhelp_api::api_help(&path[1..]);
        }
    }
    let key = path.join(" ");
    let text = match key.as_str() {
        "run" => H_RUN,
        "version" => H_VERSION,
        "base64" => H_BASE64,
        "base64 encode" => H_BASE64_ENCODE,
        "base64 decode" => H_BASE64_DECODE,
        "convert" => H_CONVERT,
        "convert pb" => H_CONVERT_PB,
        "convert json" => H_CONVERT_JSON,
        "tls" => H_TLS,
        "tls cert" => H_TLS_CERT,
        "tls ping" => H_TLS_PING,
        "tls hash" => H_TLS_HASH,
        "tls ech" => H_TLS_ECH,
        "uuid" => H_UUID,
        "x25519" => H_X25519,
        "wg" => H_WG,
        "mldsa65" => H_MLDSA65,
        "mlkem768" => H_MLKEM768,
        "vlessenc" => H_VLESSENC,
        _ => return None,
    };
    Some(text)
}

/// 官方未知主题的提示文案。
///
/// 官方 `base.Help` 逐层匹配子命令，失败时把「能匹配上的最长前缀」拼回提示里：
/// `help tls certchain` → `Run 'xray help tls'`，`help uuid extra` → `Run 'xray help uuid'`，
/// 顶层就不认识则是 `Run 'xray help'`。
pub fn unknown_topic(path: &[String]) -> String {
    let mut ok = 0;
    while ok < path.len() && help_for(&path[..ok + 1]).is_some() {
        ok += 1;
    }
    let success = if ok == 0 {
        "xray help".to_string()
    } else {
        format!("xray help {}", path[..ok].join(" "))
    };
    format!(
        "xray help {}: unknown help topic. Run '{}'.",
        path.join(" "),
        success
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn help_for_top_level_commands() {
        for cmd in [
            "run", "version", "base64", "convert", "tls", "uuid", "x25519", "wg", "mldsa65",
            "mlkem768", "vlessenc",
        ] {
            let text = help_for(&args(&[cmd])).unwrap_or_else(|| panic!("缺少顶层命令帮助：{cmd}"));
            assert!(!text.is_empty(), "{cmd} 帮助文本不应为空");
        }
    }

    #[test]
    fn help_for_subcommands() {
        for path in [
            ["base64", "encode"].as_slice(),
            ["base64", "decode"].as_slice(),
            ["convert", "pb"].as_slice(),
            ["convert", "json"].as_slice(),
            ["tls", "cert"].as_slice(),
            ["tls", "ping"].as_slice(),
            ["tls", "hash"].as_slice(),
            ["tls", "ech"].as_slice(),
        ] {
            let text = help_for(&args(path))
                .unwrap_or_else(|| panic!("缺少子命令帮助：{}", path.join(" ")));
            assert!(!text.is_empty());
        }
    }

    #[test]
    fn help_for_unknown_topics_return_none() {
        assert!(help_for(&args(&[])).is_none());
        assert!(help_for(&args(&["bogus"])).is_none());
        assert!(help_for(&args(&["tls", "unknown"])).is_none());
        assert!(help_for(&args(&["base64", "bogus"])).is_none());
        assert!(help_for(&args(&["convert", "xml"])).is_none());
    }

    #[test]
    fn help_for_api_dispatch() {
        // `api` 前缀转发给 cmdhelp_api。
        assert!(help_for(&args(&["api"])).is_some());
        assert!(help_for(&args(&["api", "stats"])).is_some());
        assert!(help_for(&args(&["api", "statssys"])).is_some());
        assert!(help_for(&args(&["api", "bogus"])).is_none());
        // 多余参数不匹配任何 api 子命令。
        assert!(help_for(&args(&["api", "stats", "extra"])).is_none());
    }

    #[test]
    fn unknown_topic_text() {
        assert_eq!(
            unknown_topic(&args(&[])),
            "xray help : unknown help topic. Run 'xray help'."
        );
        assert_eq!(
            unknown_topic(&args(&["tls", "certchain"])),
            "xray help tls certchain: unknown help topic. Run 'xray help tls'."
        );
        assert_eq!(
            unknown_topic(&args(&["uuid", "extra"])),
            "xray help uuid extra: unknown help topic. Run 'xray help uuid'."
        );
        assert_eq!(
            unknown_topic(&args(&["nonexistent"])),
            "xray help nonexistent: unknown help topic. Run 'xray help'."
        );
        assert!(unknown_topic(&args(&["foo"])).contains("foo"));
    }
}
