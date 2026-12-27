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
    /// `vlessenc`：官方该子命令不接受任何参数。
    VlessEnc(Vec<String>),
    /// `base64 <encode|decode> ...`
    Base64(Vec<String>),
    /// `tls <cert|hash|ping|ech> ...`
    Tls(Vec<String>),
}

/// `-confdir` / `-format` 的在解析期记录值，执行期（`pick_configs`）再读目录（批次 315）。
pub(crate) static CONF_DIR_ARG: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
pub(crate) static FORMAT_FLAG_ARG: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Go `flag` 包对参数名的归一：`-bogus` / `--bogus` / `---bogus` 都报 `-bogus`。
pub(crate) fn go_flag_name(tok: &str) -> String {
    format!("-{}", tok.trim_start_matches('-'))
}

/// Go `flag` 的未定义参数文案：正常是 `-name` 归一，超过两个前导破折号则直接 `bad flag syntax`。
pub(crate) fn undefined_flag(tok: &str) -> String {
    let dashes = tok.chars().take_while(|c| *c == '-').count();
    if dashes > 2 {
        format!("bad flag syntax: {tok}")
    } else {
        format!("flag provided but not defined: {}", go_flag_name(tok))
    }
}

/// Go `flag` 对**未定义**的 `-h` / `-help` 走 `ErrHelp`：只打印 usage 两行，
/// 不带 `flag provided but not defined` 错误行（退出码仍是 2）。
/// `---help` 不属于这个特判，走 `bad flag syntax`。
pub(crate) fn is_help_flag(tok: &str) -> bool {
    let dashes = tok.chars().take_while(|c| *c == '-').count();
    let name = &tok[dashes..];
    dashes <= 2 && (name == "h" || name == "help")
}

/// 官方 `flag` 报错的三行结构：错误行 + 子命令 usage 行 + `Run 'xray help <cmd>'`。
pub(crate) fn flag_err(cmd: &str, usage_line: &str, msg: String) -> String {
    format!("{msg}\nusage: {usage_line}\nRun 'xray help {cmd}' for details.")
}

/// 官方 `cmd` 包对未知子命令的报错：`xray <path>: unknown command` + `Run 'xray help[ topic]' for usage.`。
pub(crate) fn unknown_command_err(path: &str, topic: Option<&str>) -> String {
    // 官方 `base.Execute` 的 helpArg 取「cmdName 里最后一个空格之前」的部分：
    // `convert convert json` → `Run 'xray help convert convert'`，
    // `convert pb` → `Run 'xray help convert'`，顶层 `foo` → `Run 'xray help'`。
    let _ = topic;
    match path.rfind(' ').map(|i| &path[..i]) {
        Some(prefix) => {
            format!("xray {path}: unknown command\nRun 'xray help {prefix}' for usage.")
        }
        None => format!("xray {path}: unknown command\nRun 'xray help' for usage."),
    }
}

#[allow(dead_code)]
fn unknown_command_err_legacy(path: &str, topic: Option<&str>) -> String {
    match topic {
        Some(t) => format!("xray {path}: unknown command\nRun 'xray help {t}' for usage."),
        // 官方 `base.Execute`：未知命令含空格时提示取最后一个空格前的部分
        // （`xray "convert pb"` → `Run 'xray help convert'`）。
        None => match path.rfind(' ') {
            Some(i) => format!(
                "xray {path}: unknown command\nRun 'xray help {}' for usage.",
                &path[..i]
            ),
            None => format!("xray {path}: unknown command\nRun 'xray help' for usage."),
        },
    }
}

/// 子命令用法类报错：`usage: <行>` + `Run 'xray help <path>' for details.`（官方 rc=2）。
pub(crate) fn usage_error(path: &str, usage_line: &str) -> String {
    format!("usage: {usage_line}\nRun 'xray help {path}' for details.")
}

pub(crate) fn usage_error_with(path: &str, usage_line: &str, msg: String) -> String {
    format!("{msg}\nusage: {usage_line}\nRun 'xray help {path}' for details.")
}

fn is_flag_error(msg: &str) -> bool {
    msg.starts_with("flag provided but not defined:")
        || msg.starts_with("flag needs an argument:")
        // Go `flag` 对取值无法解析时的报错：`invalid value "x" for flag -expire: parse error`
        || msg.starts_with("invalid value \"")
        || msg.starts_with("invalid boolean value \"")
}

/// 把子命令里裸的 flag 报错补成官方三行（运行期错误原样放行）。
pub(crate) fn with_usage(
    res: Result<(), String>,
    path: &str,
    usage_line: &str,
) -> Result<(), String> {
    match res {
        Err(e) if is_flag_error(&e) && !e.contains("\nusage: ") => {
            Err(usage_error_with(path, usage_line, e))
        }
        other => other,
    }
}

/// 官方 CLI 退出码：用法类报错（flag / 未知子命令 / 直接印 usage）统一 2，运行期错误 1。
pub(crate) fn cli_err_code(msg: &str) -> i32 {
    let usage_like = msg.starts_with("usage: ")
        || is_flag_error(msg)
        || msg.contains(": unknown command")
        || msg.contains("\nusage: ")
        || msg.contains("for more information about a command.");
    if usage_like {
        2
    } else {
        1
    }
}

/// 生成器命令的 usage 行（官方各子命令 `UsageLine` 逐字）。
fn gen_usage_line(cmd: &str) -> &'static str {
    match cmd {
        "uuid" => "xray uuid [-i \"example\"]",
        "x25519" => "xray x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]",
        "wg" => "xray wg [-i \"private key (base64.StdEncoding)\"]",
        "mlkem768" => "xray mlkem768 [-i \"seed (base64.RawURLEncoding)\"]",
        "mldsa65" => "xray mldsa65 [-i \"seed (base64.RawURLEncoding)\"]",
        _ => "xray uuid [-i \"example\"]",
    }
}

/// 生成器命令共用参数：官方只认 `-i`（Go flag 下任意个前导破折号等价）与 `--std-encoding`。
pub(crate) fn parse_gen_flags(
    cmd: &str,
    argv: &[String],
    allow_std: bool,
) -> Result<(String, bool), String> {
    let mut input = String::new();
    let mut std_encoding = false;
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" || a == "-" {
            break;
        }
        let after_dashes = if let Some(rest) = a.strip_prefix("--") {
            rest
        } else if let Some(rest) = a.strip_prefix('-') {
            rest
        } else {
            a
        };
        if a.starts_with('-') && (after_dashes.starts_with('-') || after_dashes.starts_with('=')) {
            return Err(flag_err(
                cmd,
                gen_usage_line(cmd),
                format!("bad flag syntax: {a}"),
            ));
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        let name = flag.trim_start_matches('-');
        match name {
            "i" if flag.starts_with('-') => {
                input = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        argv.get(i).cloned().ok_or_else(|| {
                            flag_err(
                                cmd,
                                gen_usage_line(cmd),
                                format!("flag needs an argument: {}", go_flag_name(flag)),
                            )
                        })?
                    }
                };
            }
            "std-encoding" if allow_std && flag.starts_with('-') => std_encoding = true,
            // Go `flag.Parse`：第一个非 flag 参数出现即停止解析，其余全部忽略
            // （`xray uuid help` 仍然生成 UUID，不报未定义 flag）。
            _ if !flag.starts_with('-') => break,
            _ if is_help_flag(flag) => return Err(usage_error(cmd, gen_usage_line(cmd))),
            _ => return Err(flag_err(cmd, gen_usage_line(cmd), undefined_flag(flag))),
        }
        i += 1;
    }
    Ok((input, std_encoding))
}

/// 官方 `xray run` 的 usage 行（`flag` 报错时逐字打印）。
pub(crate) const RUN_USAGE_LINE: &str = "xray run [-c config.json] [-confdir dir]";

/// `run` 与旧式（无子命令）形式共用的开关。
pub(crate) fn parse_run_flags(argv: &[String], mut test: bool) -> Result<Command, String> {
    let mut paths: Vec<String> = Vec::new();
    let mut dump = false;
    let mut confdir: Option<String> = None;
    let mut format_flag = String::from("auto");
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        // Go `flag` 语义：`--` 终止 flag 解析、`-` 是普通位置参数，两者都让后续内容忽略；
        // 去掉 1~2 个前导 `-` 后仍以 `-` 或 `=` 开头则是 `bad flag syntax`。
        if a == "--" || a == "-" {
            break;
        }
        let after_dashes = if let Some(rest) = a.strip_prefix("--") {
            rest
        } else if let Some(rest) = a.strip_prefix('-') {
            rest
        } else {
            a
        };
        if a.starts_with('-') && (after_dashes.starts_with('-') || after_dashes.starts_with('=')) {
            return Err(flag_err(
                "run",
                RUN_USAGE_LINE,
                format!("bad flag syntax: {a}"),
            ));
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        // `-c x.json` 与 `-c=x.json` 都接受；Go flag 下前导破折号个数不影响解析（`--c` 亦可）。
        let take = |i: &mut usize, what: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            *i += 1;
            argv.get(*i).cloned().ok_or_else(|| {
                flag_err(
                    "run",
                    RUN_USAGE_LINE,
                    format!("flag needs an argument: {}", go_flag_name(what)),
                )
            })
        };
        let name = flag.trim_start_matches('-');
        match name {
            "c" | "config" if flag.starts_with('-') => paths.push(take(&mut i, flag)?),
            "confdir" if flag.starts_with('-') => confdir = Some(take(&mut i, flag)?),
            "test" if flag.starts_with('-') => test = true,
            // 官方只把 `-format` 用作 `-confdir` 的扩展名正则，取值不校验（未知值等同 auto）
            "format" if flag.starts_with('-') => {
                format_flag = take(&mut i, flag)?.to_ascii_lowercase()
            }
            "dump" if flag.starts_with('-') => dump = true,
            // Go `flag.Parse` 语义：首个非 flag 参数之后的内容整体忽略
            // （`xray run help` 会照常启动并用默认配置）。
            _ if !flag.starts_with('-') => break,
            _ if is_help_flag(flag) => return Err(usage_error("run", RUN_USAGE_LINE)),
            _ => return Err(flag_err("run", RUN_USAGE_LINE, undefined_flag(flag))),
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

/// 官方 `getArgsV4Compatible`：首个参数以 `-` 开头时，先用一个**只定义了 `-version`
/// 的静默 FlagSet** 解析一遍，再按结果改写子命令。
///
/// 关键点（都能实测到）：
/// - `-h` / `-help` 未定义 → Go 返回 `flag.ErrHelp`，整条命令改成 `help`（先于 version 判断）；
/// - `-version` 置 true → 改成 `version`，后面未定义的 flag 不再报错（`-version -dump`
///   只打版本横幅）；
/// - 其余情况（含未定义 flag、`--`、`-`、位置参数）→ 原参数整体当成 `run` 的参数，
///   由 run 自己的 FlagSet 再报一次错（`-dump -version` 因此报 `-version` 未定义）。
fn v4_compat_args(argv: Vec<String>) -> Vec<String> {
    let Some(first) = argv.first() else {
        return argv;
    };
    // 官方只在首个参数以 `-` 开头时进兼容分支（`-` 单独出现不算，Go 视为位置参数）。
    if !first.starts_with('-') || first == "-" {
        return argv;
    }
    let mut version = false;
    let mut help = false;
    for tok in argv.iter() {
        if tok.len() < 2 {
            break;
        }
        let body = if let Some(rest) = tok.strip_prefix("--") {
            if rest.is_empty() {
                break; // `--` 终止解析
            }
            rest
        } else if let Some(rest) = tok.strip_prefix('-') {
            rest
        } else {
            break; // 位置参数：Go `flag` 遇首个非 flag 即停止
        };
        if body.starts_with('-') || body.starts_with('=') {
            break; // `bad flag syntax`，留给 run 报
        }
        let (name, value) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (body, None),
        };
        match name {
            "version" => {
                match value {
                    None => version = true,
                    Some(v) => match v {
                        "1" | "t" | "T" | "TRUE" | "true" | "True" => version = true,
                        "0" | "f" | "F" | "FALSE" | "false" | "False" => version = false,
                        // 非法布尔值：Go 中止解析并交给 run 报错。
                        _ => break,
                    },
                }
            }
            "h" | "help" => {
                help = true;
                break;
            }
            _ => break, // 未定义 flag：Go 返回 error，解析中止
        }
    }
    if help {
        return vec!["help".to_string()];
    }
    if version {
        return vec!["version".to_string()];
    }
    let mut out = vec!["run".to_string()];
    out.extend(argv);
    out
}

/// 解析 argv（不含程序名）。
pub(crate) fn parse_args_from(argv: Vec<String>) -> Result<Command, String> {
    let argv = v4_compat_args(argv);
    let Some(first) = argv.first().cloned() else {
        // 官方行为：无参数等同于 `xray run`，配置从当前目录发现。
        return Ok(Command::Run(Vec::new()));
    };
    match first.as_str() {
        "version" | "-version" | "--version" => {
            // 官方 `xray version` 也有 FlagSet（空表）：未定义 flag 报错，
            // 位置参数按 Go `flag` 语义忽略。
            // 只在第一个剩余参数是 flag 时报错：Go `flag.Parse` 遇到位置参数即停止，
            // 后面的 `-x` 也就不会再被当成 flag。
            if let Some(tok) = argv.get(1).filter(|t| t.starts_with('-')) {
                if is_help_flag(tok) {
                    return Err(usage_error("version", "xray version"));
                }
                return Err(flag_err("version", "xray version", undefined_flag(tok)));
            }
            Ok(Command::Version)
        }
        "help" | "-h" | "--help" | "-help" => Ok(Command::Help(argv[1..].to_vec())),
        // 官方子命令的 `cmd` 包把首个 `help` 当内建命令：`xray api help` 与
        // `xray help api` 输出完全相同且 rc=0（`help <sub>` 递归到子命令用法）。
        "convert" | "tls" | "api" | "base64" if argv.get(1).map(|s| s.as_str()) == Some("help") => {
            let mut path = vec![first.clone()];
            path.extend(argv[2..].iter().cloned());
            Ok(Command::Help(path))
        }
        "convert" => Ok(Command::Convert(argv[1..].to_vec())),
        "tls" => Ok(Command::Tls(argv[1..].to_vec())),
        "api" => Ok(Command::Api(argv[1..].to_vec())),
        "run" => parse_run_flags(&argv[1..], false),
        "uuid" => Ok(Command::Uuid(parse_gen_flags("uuid", &argv[1..], false)?.0)),
        "x25519" => {
            let (input, std_encoding) = parse_gen_flags("x25519", &argv[1..], true)?;
            Ok(Command::X25519 {
                std_encoding,
                input,
            })
        }
        "wg" => Ok(Command::Wg(parse_gen_flags("wg", &argv[1..], false)?.0)),
        "mlkem768" => Ok(Command::MlKem768(
            parse_gen_flags("mlkem768", &argv[1..], false)?.0,
        )),
        "mldsa65" => Ok(Command::MlDsa65(
            parse_gen_flags("mldsa65", &argv[1..], false)?.0,
        )),
        "vlessenc" => {
            // 官方 `vlessenc` 的 UsageLine 就是 `xray vlessenc`，任何参数都算未定义。
            if let Some(other) = argv[1..].iter().find(|a| a.starts_with('-')) {
                if is_help_flag(other) {
                    return Err(usage_error("vlessenc", "xray vlessenc"));
                }
                return Err(flag_err("vlessenc", "xray vlessenc", undefined_flag(other)));
            }
            Ok(Command::VlessEnc(argv[1..].to_vec()))
        }
        "base64" => Ok(Command::Base64(argv[1..].to_vec())),
        // 兼容 v4 的旧式写法：开关直接跟在可执行文件后面。
        _ if first.starts_with('-') => parse_run_flags(&argv, false),
        other => Err(unknown_command_err(other, None)),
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

/// 官方 `filesystem.ReadCert`：绝对路径直接用；相对路径按 `platform.GetCertLocation`
/// （`xray.location.cert` / `XRAY_LOCATION_CERT`，缺省可执行文件目录）拼接。
/// 错误文案复刻 Go `os.Open`。
pub(crate) fn read_cert_file(file: &str) -> Result<Vec<u8>, String> {
    let path = if std::path::Path::new(file).is_absolute() {
        std::path::PathBuf::from(file)
    } else {
        let dir = env_flag(&["xray.location.cert", "XRAY_LOCATION_CERT"]).unwrap_or_else(exe_dir);
        std::path::Path::new(&dir).join(file)
    };
    std::fs::read(&path).map_err(|e| go_path_error("open", &path.to_string_lossy(), &e))
}

/// 官方 `os.ReadFile` / `os.WriteFile` 的 `*PathError` 文案：`open <path>: <原因>`。
/// Rust 的 `io::Error` Display 是 `No such file or directory (os error 2)`，必须自己映射。
pub(crate) fn go_path_error(op: &str, path: &str, e: &std::io::Error) -> String {
    let reason = match e.raw_os_error() {
        Some(2) => "no such file or directory".to_string(),
        Some(13) => "permission denied".to_string(),
        Some(21) => "is a directory".to_string(),
        _ => e.to_string().to_lowercase(),
    };
    format!("{op} {path}: {reason}")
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
    // 官方 `readConfDir` 失败走 `log.Fatal`：错误只带 `open <dir>: <Go 短语>`，
    // 输出到 stderr 并以 1 退出（不是 `Failed to start:` 的 23）。用前缀把这种
    // 「直接致命退出」的错误与普通配置错误区分开。
    let entries = std::fs::read_dir(dir).map_err(|e| {
        format!(
            "{FATAL_LOG_PREFIX}{}",
            crate::pbjson::go_os_error("open", dir, &e)
        )
    })?;
    for e in entries {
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

/// 前缀标记：错误要按官方 `log.Fatal` 处理（stderr + rc=1），不走 `Failed to start:` 的 23。
pub(crate) const FATAL_LOG_PREFIX: &str = "\u{1}fatal:";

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
            // 官方先打 `Using confdir from arg`，再 `readConfDir`：目录不可读时
            // 探测行也在致命错误之前。
            if verbose {
                print_std_log(&format!("Using confdir from arg: {dir}"));
            }
            out.extend(collect_confdir(&dir, exts)?);
            used_confdir = true;
        }
    }
    if !used_confdir {
        if let Some(dir) = env_flag(&["xray.location.confdir", "XRAY_LOCATION_CONFDIR"]) {
            if std::path::Path::new(&dir).is_dir() {
                if verbose {
                    print_std_log(&format!("Using confdir from env: {dir}"));
                }
                out.extend(collect_confdir(&dir, exts)?);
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
        assert_eq!(
            parse_gen_flags("uuid", &args![], false),
            Ok((String::new(), false))
        );
    }

    #[test]
    fn gen_flags_input_forms() {
        assert_eq!(
            parse_gen_flags("uuid", &args!["-i", "abc"], false),
            Ok(("abc".into(), false))
        );
        assert_eq!(
            parse_gen_flags("uuid", &args!["-i=abc"], false),
            Ok(("abc".into(), false))
        );
        // Go flag 下 `--i` 等价 `-i`。
        assert_eq!(
            parse_gen_flags("uuid", &args!["--i=abc"], false),
            Ok(("abc".into(), false))
        );
        // 官方只注册了 `i`，`--input` 属于未定义 flag（带三行 usage）。
        let err = parse_gen_flags("uuid", &args!["--input", "x"], false).unwrap_err();
        assert_eq!(
            err,
            "flag provided but not defined: -input\n\
             usage: xray uuid [-i \"example\"]\n\
             Run 'xray help uuid' for details."
        );
    }

    #[test]
    fn gen_flags_input_missing_value_errors() {
        let err = parse_gen_flags("uuid", &args!["-i"], false).unwrap_err();
        assert!(err.contains("flag needs an argument"), "{err}");
    }

    #[test]
    fn gen_flags_std_encoding_allowed_and_denied() {
        assert_eq!(
            parse_gen_flags("x25519", &args!["-i", "k", "--std-encoding"], true),
            Ok(("k".into(), true))
        );
        assert_eq!(
            parse_gen_flags("x25519", &args!["--std-encoding"], true),
            Ok((String::new(), true))
        );
        // allow_std=false 时该开关视为未知 flag。
        let err = parse_gen_flags("uuid", &args!["--std-encoding"], false).unwrap_err();
        assert_eq!(
            err,
            "flag provided but not defined: -std-encoding\nusage: xray uuid [-i \"example\"]\nRun 'xray help uuid' for details."
        );
    }

    #[test]
    fn gen_flags_unknown_flag_and_later_override() {
        assert!(parse_gen_flags("uuid", &args!["--bogus"], false).is_err());
        // 重复 -i 以后者为准。
        assert_eq!(
            parse_gen_flags("uuid", &args!["-i=a", "-i=b"], false),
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
        // 官方：`--help` 命中未定义的 -help 直接返回 ["help"]，后面的 `x` 被丢弃，
        // 于是打的是顶层 usage 而不是 `help x`（实测 rc=0、stdout 为 usage）。
        assert_eq!(
            parse_args_from(vec!["--help".into(), "x".into()]),
            Ok(Command::Help(Vec::new()))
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
            Ok(Command::VlessEnc(vec![]))
        );
    }

    #[test]
    fn args_positional_args_ignored_like_go_flag() {
        // Go `flag.Parse`：首个非 flag 参数之后整体忽略。
        assert_eq!(
            parse_args_from(vec!["uuid".into(), "help".into()]),
            Ok(Command::Uuid(String::new()))
        );
        assert_eq!(
            parse_args_from(vec!["wg".into(), "help".into(), "-i".into(), "k".into()]),
            Ok(Command::Wg(String::new()))
        );
        assert_eq!(
            parse_args_from(vec!["run".into(), "help".into()]),
            Ok(Command::Run(Vec::new()))
        );
        // `version` 有 FlagSet：未定义 flag 报错，位置参数忽略。
        assert_eq!(
            parse_args_from(vec!["version".into(), "help".into()]),
            Ok(Command::Version)
        );
        let err = parse_args_from(vec!["version".into(), "--bogus".into()]).unwrap_err();
        assert_eq!(
            err,
            "flag provided but not defined: -bogus\nusage: xray version\nRun 'xray help version' for details."
        );
    }

    #[test]
    fn args_subcommand_help_forwarded_to_help_topic() {
        // `xray api help` 与 `xray help api` 等价（官方 `cmd` 包的内建 help）。
        assert_eq!(
            parse_args_from(vec!["api".into(), "help".into()]),
            Ok(Command::Help(vec!["api".into()]))
        );
        assert_eq!(
            parse_args_from(vec!["api".into(), "help".into(), "stats".into()]),
            Ok(Command::Help(vec!["api".into(), "stats".into()]))
        );
        for c in ["base64", "tls", "convert"] {
            assert_eq!(
                parse_args_from(vec![c.into(), "help".into()]),
                Ok(Command::Help(vec![c.into()])),
                "{c}"
            );
        }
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
        // 官方 `readConfDir` 失败走 `log.Fatal`：错误本身是 `open <dir>: <Go 短语>`，
        // 由前缀标记让 boot 打成 stderr 并退 1（不是 `confdir …: …` 的 23）。
        let err = collect_confdir("/nonexistent/rxray-cli-test-dir", &["json"]).unwrap_err();
        assert_eq!(
            err,
            format!(
                "{FATAL_LOG_PREFIX}open /nonexistent/rxray-cli-test-dir: no such file or directory"
            )
        );
    }

    #[test]
    fn args_v4_compat_rewrites_switches() {
        // 官方 `getArgsV4Compatible`：首个参数带 `-` 时先按「只认 -version」解析。
        assert_eq!(
            parse_args_from(vec!["-version".into()]),
            Ok(Command::Version)
        );
        // `-version` 之后的未定义 flag 不再报错。
        assert_eq!(
            parse_args_from(vec!["-version".into(), "-dump".into()]),
            Ok(Command::Version)
        );
        // `-h` 优先于 version（Go 返回 ErrHelp）。
        assert_eq!(
            parse_args_from(vec!["-version".into(), "-h".into()]),
            Ok(Command::Help(Vec::new()))
        );
        assert_eq!(
            parse_args_from(vec!["-h".into(), "-version".into()]),
            Ok(Command::Help(Vec::new()))
        );
        // 首个 flag 未定义时整体交给 run：报 `-dump` 未定义。
        assert!(parse_args_from(vec!["-dump".into(), "-version".into()]).is_err());
        // `--` 是终止符：被消费掉后 run 无位置参数，按 stdin 处理。
        assert_eq!(
            parse_args_from(vec!["--".into()]),
            Ok(Command::Run(Vec::new()))
        );
        // `-` 在 Go flag 里也是位置参数（解析到它就停），run 不使用位置参数，
        // 于是与本仓「直接终止解析、后续开关一并忽略」等价：二者都回到 stdin 配置。
        assert_eq!(
            parse_args_from(vec!["-".into()]),
            Ok(Command::Run(Vec::new()))
        );
        // 停解析后 `-c` 变成位置参数而不生效，官方实测同样是 stdin。
        assert_eq!(
            parse_args_from(vec!["-".into(), "-c".into(), "x.json".into()]),
            Ok(Command::Run(Vec::new()))
        );
        // 非法语法 `---x` 由 run 报 bad flag syntax。
        let err = parse_args_from(vec!["-test".into(), "---x".into()]).unwrap_err();
        assert!(err.contains("bad flag syntax: ---x"), "{err}");
    }
}
