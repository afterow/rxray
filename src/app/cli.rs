//! 命令行解析与配置文件发现。

#![allow(unused_imports)]

use crate::*;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Run(Vec<String>),
    /// `run -dump`：只打印合并后的配置，不启动服务（官方 `executeRun` 先看 dump flag）。
    Dump(Vec<String>),
    Test(Vec<String>),
    Version,
    Help(Vec<String>),
    /// 官方有、rxray 尚未实现的命令（先如实报未实现，不伪装成 unknown command）
    // 未实现命令的占位分支，帮助文案里仍会列出。
    #[allow(dead_code)]
    Unimplemented(String),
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

/// Flags shared by `run` and the legacy (no-subcommand) form.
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
        // `-c x.json` and `-c=x.json` are both accepted, like Go's flag pkg.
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
    *CONF_DIR_ARG.lock().unwrap() = confdir;
    *FORMAT_FLAG_ARG.lock().unwrap() = format_flag;
    Ok(if dump {
        Command::Dump(paths)
    } else if test {
        Command::Test(paths)
    } else {
        Command::Run(paths)
    })
}

/// Parse argv (without the program name).
pub(crate) fn parse_args_from(argv: Vec<String>) -> Result<Command, String> {
    let Some(first) = argv.first().cloned() else {
        // Official: no arguments == `xray run`, config discovered from cwd.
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
        // Legacy v4-compatible form: flags straight after the executable.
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

/// Find the config the official CLI would pick when no `-c` is given:
/// `./config.json`, `./config.jsonc`, then `$XRAY_LOCATION_CONFIG/config.json`.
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
    let exts = confdir_exts(&FORMAT_FLAG_ARG.lock().unwrap().clone());
    let mut used_confdir = false;
    if let Some(dir) = CONF_DIR_ARG.lock().unwrap().clone() {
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

/// 探测 `/dev/net/tun` 是否可用（不创建接口，只验证环境条件）。
pub(crate) fn tun_device_probe() -> Result<(), String> {
    let path = std::path::Path::new("/dev/net/tun");
    if !path.exists() {
        return Err("/dev/net/tun not present".to_string());
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("/dev/net/tun: {e}")),
    }
}
