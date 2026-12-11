//! 命令行解析与配置文件发现。

#![allow(unused_imports)]

use crate::util::lockok::LockOk;
use crate::*;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Run(Vec<String>),
    /// `run -dump`：只打印合并后的配置，不启动服务（官方 `executeRun` 先看 dump flag）。
    Dump(Vec<String>),
    Test(Vec<String>),
    Version,
    Help(Vec<String>),
    Convert(Vec<String>),
    Api(Vec<String>),
    /// 官方生成器命令：`uuid -i <text>`
    Uuid(String),
    /// `x25519 [-i <key>] [--std-encoding]`
    X25519 {
        std_encoding: bool,
        input: String,
    },
    /// `wg [-i <key>]`
    Wg(String),
    /// `mlkem768 [-i <seed>]`
    MlKem768(String),
    /// `mldsa65 [-i <seed>]`
    MlDsa65(String),
    /// `vlessenc`
    VlessEnc,
    /// `base64 <encode|decode> ...`
    Base64(Vec<String>),
    /// `tls <cert|hash|ping|ech> ...`
    Tls(Vec<String>),
}

/// `-confdir` / `-format` 的在解析期记录值，执行期（`pick_configs`）再读目录（批次 315）。
pub(crate) static CONF_DIR_ARG: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
pub(crate) static FORMAT_FLAG_ARG: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// 生成器命令共用参数：官方只认 `-i`（`-i=值` 亦可）与 `--std-encoding`。
pub(crate) fn parse_gen_flags(argv: &[String], allow_std: bool) -> Result<(String, bool), String> {
    let mut input = String::new();
    let mut std_encoding = false;
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        match flag {
            "-i" | "-input" | "--input" => {
                input = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        argv.get(i)
                            .cloned()
                            .ok_or_else(|| format!("flag needs an argument: {flag}"))?
                    }
                };
            }
            "-std-encoding" | "--std-encoding" if allow_std => std_encoding = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok((input, std_encoding))
}

/// `run` 与旧式（无子命令）形式共用的开关。
pub(crate) fn parse_run_flags(argv: &[String], mut test: bool) -> Result<Command, String> {
    let mut paths: Vec<String> = Vec::new();
    let mut dump = false;
    let mut confdir: Option<String> = None;
    let mut format_flag = String::from("auto");
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        // `-c x.json` 与 `-c=x.json` 都接受，与 Go 的 flag 包一致。
        let take = |i: &mut usize, what: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            *i += 1;
            argv.get(*i)
                .cloned()
                .ok_or_else(|| format!("flag needs an argument: {what}"))
        };
        match flag {
            "-c" | "-config" | "--config" => paths.push(take(&mut i, flag)?),
            "-confdir" | "--confdir" => confdir = Some(take(&mut i, flag)?),
            "-test" | "--test" => test = true,
            // 官方只把 `-format` 用作 `-confdir` 的扩展名正则，取值不校验（未知值等同 auto）
            "-format" | "--format" => format_flag = take(&mut i, flag)?.to_ascii_lowercase(),
            "-dump" | "--dump" => dump = true,
            other => return Err(format!("flag provided but not defined: {other}")),
        }
        i += 1;
    }
    // 官方 `-confdir` / `-format` 只记录，真正读目录发生在 `startXray` 的
    // `getConfigFilePath`（为了按需打印 `Using confdir from arg/env: …`，批次 315）。
    *CONF_DIR_ARG.lock_ok() = confdir;
    *FORMAT_FLAG_ARG.lock_ok() = format_flag;
    Ok(if dump {
        Command::Dump(paths)
    } else if test {
        Command::Test(paths)
    } else {
        Command::Run(paths)
    })
}

/// 解析 argv（不含程序名）。
pub(crate) fn parse_args_from(argv: Vec<String>) -> Result<Command, String> {
    let Some(first) = argv.first().cloned() else {
        // 官方行为：无参数等同于 `xray run`，配置从当前目录发现。
        return Ok(Command::Run(Vec::new()));
    };
    match first.as_str() {
        "version" | "-version" | "--version" => Ok(Command::Version),
        "help" | "-h" | "--help" | "-help" => Ok(Command::Help(argv[1..].to_vec())),
        "convert" => Ok(Command::Convert(argv[1..].to_vec())),
        "tls" => Ok(Command::Tls(argv[1..].to_vec())),
        "api" => Ok(Command::Api(argv[1..].to_vec())),
        "run" => parse_run_flags(&argv[1..], false),
        "uuid" => Ok(Command::Uuid(parse_gen_flags(&argv[1..], false)?.0)),
        "x25519" => {
            let (input, std_encoding) = parse_gen_flags(&argv[1..], true)?;
            Ok(Command::X25519 {
                std_encoding,
                input,
            })
        }
        "wg" => Ok(Command::Wg(parse_gen_flags(&argv[1..], false)?.0)),
        "mlkem768" => Ok(Command::MlKem768(parse_gen_flags(&argv[1..], false)?.0)),
        "mldsa65" => Ok(Command::MlDsa65(parse_gen_flags(&argv[1..], false)?.0)),
        "vlessenc" => Ok(Command::VlessEnc),
        "base64" => Ok(Command::Base64(argv[1..].to_vec())),
        // 兼容 v4 的旧式写法：开关直接跟在可执行文件后面。
        _ if first.starts_with('-') => parse_run_flags(&argv, false),
        other => Err(format!("unknown command: {other}")),
    }
}

/// 官方 `getRegepxByFormat`：`-format` 决定 `-confdir` 收哪些后缀。
pub(crate) fn confdir_exts(format: &str) -> &'static [&'static str] {
    match format {
        "json" => &["json", "jsonc"],
        "toml" => &["toml"],
        "yaml" | "yml" => &["yaml", "yml"],
        _ => &["json", "jsonc", "toml", "yaml", "yml"],
    }
}

/// 找出官方 CLI 在没有 `-c` 时会选的配置：
/// `./config.json`、`./config.jsonc`，然后是 `$XRAY_LOCATION_CONFIG/config.json`。
/// 官方 `getConfigFilePath(verbose)` 的探测顺序（批次 315）：
///
/// 1. `-confdir` 是目录 → 收该目录（`-format` 决定后缀），打印 `Using confdir from arg: <dir>`；
/// 2. 否则 `$XRAY_LOCATION_CONFDIR`（或 `xray.location.confdir`）是目录 → 同上，
///    打印 `Using confdir from env: <dir>`；
/// 3. `-c` / confdir 已给出文件 → 直接返回（`-c` 的在前、confdir 的 append 在后）；
/// 4. cwd 下 `config.{json,jsonc,toml,yaml,yml}`（**绝对路径**），打印 `Using default config:  <path>`；
/// 5. `$XRAY_LOCATION_CONFIG/config.json`（或 `xray.location.config`，默认可执行目录），
///    打印 `Using config from env:  <path>`；
/// 6. 否则 `stdin:`，打印 `Using config from STDIN`。
///
/// 这些 `Using …` 行走官方 `log.Println`（**stderr**、无 `[Info]` 前缀），且只在
/// `run`/`-test`（verbose=true）打印，`-dump` 不打印。目录不存在一律静默跳过。
pub(crate) fn discover_config(verbose: bool) -> Result<String, String> {
    if let Ok(cwd) = std::env::current_dir() {
        for name in [
            "config.json",
            "config.jsonc",
            "config.toml",
            "config.yaml",
            "config.yml",
        ] {
            let p = cwd.join(name);
            if p.is_file() {
                let shown = p.display().to_string();
                if verbose {
                    print_std_log(&format!("Using default config:  {shown}"));
                }
                return Ok(shown);
            }
        }
    }
    let config_dir =
        env_flag(&["xray.location.config", "XRAY_LOCATION_CONFIG"]).unwrap_or_else(exe_dir);
    let p = std::path::Path::new(&config_dir).join("config.json");
    if p.is_file() {
        let shown = p.display().to_string();
        if verbose {
            print_std_log(&format!("Using config from env:  {shown}"));
        }
        return Ok(shown);
    }
    if verbose {
        print_std_log("Using config from STDIN");
    }
    Ok("stdin:".to_string())
}

/// 官方 `platform.NewEnvFlag`：原名（小写点）优先，其次 `XRAY_LOCATION_X` 形式；
/// 只要环境变量存在就用（空串也算）。
pub(crate) fn env_flag(names: &[&str]) -> Option<String> {
    for n in names {
        if let Ok(v) = std::env::var(n) {
            return Some(v);
        }
    }
    None
}

pub(crate) fn exe_dir() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.display().to_string()))
        .unwrap_or_default()
}

/// 官方 `readConfDir`：`os.ReadDir` 结果本身按文件名排序。
pub(crate) fn collect_confdir(dir: &str, exts: &[&str]) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for e in std::fs::read_dir(dir).map_err(|e| format!("confdir {dir}: {e}"))? {
        let p = e.map_err(|e| format!("confdir {dir}: {e}"))?.path();
        // 官方 `getRegepxByFormat` 的正则区分大小写：`U.JSON` 不会被 `-confdir` 收录
        // （单文件 `-c U.JSON` 仍按 `GetFormat` 的 `ToLower` 识别为 json）。
        let ext = p.extension().and_then(|x| x.to_str());
        if ext.map(|x| exts.contains(&x)).unwrap_or(false) {
            found.push(p.display().to_string());
        }
    }
    found.sort();
    Ok(found)
}

/// 官方 `log.Println` 的行：`YYYY/MM/DD HH:MM:SS.ffffff <msg>`，输出 stderr。
pub(crate) fn print_std_log(msg: &str) {
    eprintln!("{} {msg}", serial_timestamp());
}

pub(crate) fn pick_configs(paths: Vec<String>, verbose: bool) -> Result<Vec<String>, String> {
    let mut out = paths;
    let exts = confdir_exts(&FORMAT_FLAG_ARG.lock_ok().clone());
    let mut used_confdir = false;
    if let Some(dir) = CONF_DIR_ARG.lock_ok().clone() {
        if std::path::Path::new(&dir).is_dir() {
            out.extend(collect_confdir(&dir, exts)?);
            if verbose {
                print_std_log(&format!("Using confdir from arg: {dir}"));
            }
            used_confdir = true;
        }
    }
    if !used_confdir {
        if let Some(dir) = env_flag(&["xray.location.confdir", "XRAY_LOCATION_CONFDIR"]) {
            if std::path::Path::new(&dir).is_dir() {
                out.extend(collect_confdir(&dir, exts)?);
                if verbose {
                    print_std_log(&format!("Using confdir from env: {dir}"));
                }
                used_confdir = true;
            }
        }
    }
    let _ = used_confdir;
    if !out.is_empty() {
        return Ok(out);
    }
    Ok(vec![discover_config(verbose)?])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// 测试辅助：把 `&[&str]` 转成函数要求的 `&[String]`（经 `&args![...]` 传参）。
    macro_rules! args {
        ($($x:expr),* $(,)?) => {
            [$($x.to_string()),*]
        };
    }

    // ---------- parse_gen_flags ----------

    #[test]
    fn gen_flags_empty() {
        assert_eq!(parse_gen_flags(&args![], false), Ok((String::new(), false)));
    }

    #[test]
    fn gen_flags_input_forms() {
        assert_eq!(
            parse_gen_flags(&args!["-i", "abc"], false),
            Ok(("abc".into(), false))
        );
        assert_eq!(
            parse_gen_flags(&args!["-i=abc"], false),
            Ok(("abc".into(), false))
        );
        assert_eq!(
            parse_gen_flags(&args!["--input", "x"], false),
            Ok(("x".into(), false))
        );
        assert_eq!(
            parse_gen_flags(&args!["-input", "y"], false),
            Ok(("y".into(), false))
        );
    }

    #[test]
    fn gen_flags_input_missing_value_errors() {
        let err = parse_gen_flags(&args!["-i"], false).unwrap_err();
        assert!(err.contains("flag needs an argument"), "{err}");
    }

    #[test]
    fn gen_flags_std_encoding_allowed_and_denied() {
        assert_eq!(
            parse_gen_flags(&args!["-i", "k", "--std-encoding"], true),
            Ok(("k".into(), true))
        );
        assert_eq!(
            parse_gen_flags(&args!["--std-encoding"], true),
            Ok((String::new(), true))
        );
        // allow_std=false 时该开关视为未知 flag。
        let err = parse_gen_flags(&args!["--std-encoding"], false).unwrap_err();
        assert!(err.contains("unknown flag"), "{err}");
    }

    #[test]
    fn gen_flags_unknown_flag_and_later_override() {
        assert!(parse_gen_flags(&args!["--bogus"], false).is_err());
        // 重复 -i 以后者为准。
        assert_eq!(
            parse_gen_flags(&args!["-i=a", "-i=b"], false),
            Ok(("b".into(), false))
        );
    }

    // ---------- parse_run_flags ----------

    #[test]
    fn run_flags_empty_is_run() {
        assert_eq!(
            parse_run_flags(&args![], false),
            Ok(Command::Run(Vec::new()))
        );
    }

    #[test]
    fn run_flags_collects_config_paths() {
        assert_eq!(
            parse_run_flags(&args!["-c", "a.json", "-c", "b.json"], false),
            Ok(Command::Run(vec!["a.json".into(), "b.json".into()]))
        );
        assert_eq!(
            parse_run_flags(&args!["-c=a.json"], false),
            Ok(Command::Run(vec!["a.json".into()]))
        );
        assert_eq!(
            parse_run_flags(&args!["--config", "x.json"], false),
            Ok(Command::Run(vec!["x.json".into()]))
        );
    }

    #[test]
    fn run_flags_test_and_dump_priority() {
        assert_eq!(
            parse_run_flags(&args!["-test"], false),
            Ok(Command::Test(Vec::new()))
        );
        assert_eq!(
            parse_run_flags(&args!["-dump"], false),
            Ok(Command::Dump(Vec::new()))
        );
        // dump 优先于 test（官方先看 dump flag）。
        assert_eq!(
            parse_run_flags(&args!["-dump", "-test"], false),
            Ok(Command::Dump(Vec::new()))
        );
        // 传入 test=true 且无 dump → Test。
        assert_eq!(
            parse_run_flags(&args![], true),
            Ok(Command::Test(Vec::new()))
        );
    }

    #[test]
    fn run_flags_confdir_and_format() {
        assert_eq!(
            parse_run_flags(&args!["-confdir", "/d", "-format", "toml"], false),
            Ok(Command::Run(Vec::new()))
        );
        assert_eq!(
            parse_run_flags(&args!["-confdir=/d"], false),
            Ok(Command::Run(Vec::new()))
        );
    }

    #[test]
    fn run_flags_unknown_and_missing_value() {
        let err = parse_run_flags(&args!["-unknown"], false).unwrap_err();
        assert!(err.contains("flag provided but not defined"), "{err}");
        let err = parse_run_flags(&args!["-c"], false).unwrap_err();
        assert!(err.contains("flag needs an argument"), "{err}");
    }

    // ---------- parse_args_from 子命令分发 ----------

    #[test]
    fn args_empty_defaults_to_run() {
        assert_eq!(parse_args_from(vec![]), Ok(Command::Run(Vec::new())));
    }

    #[test]
    fn args_version_variants() {
        for a in ["version", "-version", "--version"] {
            assert_eq!(parse_args_from(vec![a.into()]), Ok(Command::Version), "{a}");
        }
    }

    #[test]
    fn args_help_variants_pass_remaining() {
        assert_eq!(
            parse_args_from(vec!["help".into()]),
            Ok(Command::Help(Vec::new()))
        );
        assert_eq!(
            parse_args_from(vec!["-h".into()]),
            Ok(Command::Help(Vec::new()))
        );
        assert_eq!(
            parse_args_from(vec!["--help".into(), "x".into()]),
            Ok(Command::Help(vec!["x".into()]))
        );
    }

    #[test]
    fn args_run_subcommand() {
        assert_eq!(
            parse_args_from(vec!["run".into()]),
            Ok(Command::Run(Vec::new()))
        );
        assert_eq!(
            parse_args_from(vec!["run".into(), "-c".into(), "a.json".into()]),
            Ok(Command::Run(vec!["a.json".into()]))
        );
    }

    #[test]
    fn args_generator_commands() {
        assert_eq!(
            parse_args_from(vec!["uuid".into(), "-i".into(), "abc".into()]),
            Ok(Command::Uuid("abc".into()))
        );
        assert_eq!(
            parse_args_from(vec![
                "x25519".into(),
                "-i".into(),
                "k".into(),
                "--std-encoding".into()
            ]),
            Ok(Command::X25519 {
                std_encoding: true,
                input: "k".into()
            })
        );
        assert_eq!(
            parse_args_from(vec!["x25519".into(), "-i".into(), "k".into()]),
            Ok(Command::X25519 {
                std_encoding: false,
                input: "k".into()
            })
        );
        assert_eq!(
            parse_args_from(vec!["wg".into(), "-i".into(), "w".into()]),
            Ok(Command::Wg("w".into()))
        );
        assert_eq!(
            parse_args_from(vec!["mlkem768".into(), "-i".into(), "m".into()]),
            Ok(Command::MlKem768("m".into()))
        );
        assert_eq!(
            parse_args_from(vec!["mldsa65".into(), "-i".into(), "d".into()]),
            Ok(Command::MlDsa65("d".into()))
        );
        assert_eq!(
            parse_args_from(vec!["vlessenc".into()]),
            Ok(Command::VlessEnc)
        );
    }

    #[test]
    fn args_passthrough_subcommands() {
        assert_eq!(
            parse_args_from(vec!["base64".into(), "encode".into(), "abc".into()]),
            Ok(Command::Base64(vec!["encode".into(), "abc".into()]))
        );
        assert_eq!(
            parse_args_from(vec!["tls".into(), "cert".into(), "x".into()]),
            Ok(Command::Tls(vec!["cert".into(), "x".into()]))
        );
        assert_eq!(
            parse_args_from(vec!["api".into(), "x".into()]),
            Ok(Command::Api(vec!["x".into()]))
        );
        assert_eq!(
            parse_args_from(vec!["convert".into(), "x".into()]),
            Ok(Command::Convert(vec!["x".into()]))
        );
    }

    #[test]
    fn args_legacy_dash_form_and_unknown_command() {
        // 旧式：开关直接跟在可执行文件后（首参以 - 开头）。
        assert_eq!(
            parse_args_from(vec!["-c".into(), "a.json".into()]),
            Ok(Command::Run(vec!["a.json".into()]))
        );
        let err = parse_args_from(vec!["unknowncmd".into()]).unwrap_err();
        assert!(err.contains("unknown command"), "{err}");
    }

    // ---------- confdir_exts ----------

    #[test]
    fn confdir_exts_by_format() {
        assert_eq!(confdir_exts("json"), &["json", "jsonc"]);
        assert_eq!(confdir_exts("toml"), &["toml"]);
        assert_eq!(confdir_exts("yaml"), &["yaml", "yml"]);
        assert_eq!(confdir_exts("yml"), &["yaml", "yml"]);
        // 未知/空/auto 收全部后缀。
        let all = ["json", "jsonc", "toml", "yaml", "yml"];
        assert_eq!(confdir_exts("auto"), &all);
        assert_eq!(confdir_exts(""), &all);
        assert_eq!(confdir_exts("weird"), &all);
    }

    // ---------- collect_confdir ----------

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(tag: &str) -> PathBuf {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rxray-cli-test-{tag}-{}-{n}", nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn file_names(paths: &[String]) -> Vec<String> {
        paths
            .iter()
            .map(|p| {
                std::path::Path::new(p)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn collect_confdir_filters_and_sorts() {
        let dir = make_temp_dir("sort");
        for name in ["b.json", "a.jsonc", "c.toml", "d.txt", "e.JSON"] {
            std::fs::write(dir.join(name), b"{}").unwrap();
        }
        let found = collect_confdir(&dir.display().to_string(), &["json", "jsonc"]).unwrap();
        // 只收小写 json/jsonc；.JSON 大小写敏感被排除，.toml/.txt 不在白名单。
        assert_eq!(file_names(&found), vec!["a.jsonc", "b.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_confdir_empty_dir() {
        let dir = make_temp_dir("empty");
        let found = collect_confdir(&dir.display().to_string(), &["json"]).unwrap();
        assert!(found.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_confdir_missing_dir_errors() {
        let err = collect_confdir("/nonexistent/rxray-cli-test-dir", &["json"]).unwrap_err();
        assert!(err.contains("confdir"), "{err}");
    }
}
