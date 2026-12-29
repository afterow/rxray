//! 配置加载：版本比较、单文件加载与批量路径加载。

#![allow(unused_imports)]

use crate::util::lockok::LockOk;
use crate::*;

/// 本仓宣称兼容的核心版本（官方 `core.Version_x/y/z`）。
pub const CORE_VERSION: &str = "26.12.22";

/// 官方 `app/version.compareVersions`：按 `.` 切段、短的一侧补 0、逐段比整数。
pub(crate) fn compare_versions(v1: &str, v2: &str) -> Result<i32, String> {
    let mut a: Vec<&str> = v1.split('.').collect();
    let mut b: Vec<&str> = v2.split('.').collect();
    while a.len() < b.len() {
        a.push("0");
    }
    while b.len() < a.len() {
        b.push("0");
    }
    for i in 0..a.len() {
        let n1: i64 = a[i]
            .parse()
            .map_err(|_| format!("invalid version component {} in {}", a[i], v1))?;
        let n2: i64 = b[i]
            .parse()
            .map_err(|_| format!("invalid version component {} in {}", b[i], v2))?;
        if n1 < n2 {
            return Ok(-1);
        }
        if n1 > n2 {
            return Ok(1);
        }
    }
    Ok(0)
}

/// 单文件加载：json/jsonc 走原文（保留字节级错误位置），yaml/toml 先转 JSON 文本再走同一套检查。
pub(crate) fn load_single_config(p: &str) -> Result<Config, String> {
    let fmt = crate::configfmt::config_format(p);
    // 官方 `main/confloader`（v26.12.22 起错误前缀不再带 `/external`）：
    // `http(s)://`、`@abstract[:/api]`、`/path.sock[:/api]`
    // 先按 URL 发 GET 拿内容，再走同一个 `Decode*Config`。错误链是
    // `infra/conf/serial: failed to read config: &{Name:…} > main/confloader: …`。
    if crate::configfetch::is_remote_source(p) {
        let target = crate::configfetch::canonical_target(p);
        let raw = crate::configfetch::fetch_http_content(&target).map_err(|e| {
            format!(
                "infra/conf/serial: failed to read config: &{{Name:{p} Format:{fmt}}} > main/confloader: {e}"
            )
        })?;
        let text = String::from_utf8_lossy(&raw).to_string();
        let json_text = crate::configfmt::convert_text_to_json(&text, fmt).map_err(|e| {
            let inner = match e {
                crate::configfmt::ConfigReadError::Open(x) => x,
                crate::configfmt::ConfigReadError::Decode(x) => x,
            };
            format!(
                "infra/conf/serial: failed to decode config: &{{Name:{p} Format:{fmt}}} > {inner}"
            )
        })?;
        let text = crate::configfmt::decode_json_text(&json_text).map_err(|e| {
            format!("infra/conf/serial: failed to decode config: &{{Name:{p} Format:{fmt}}} > {e}")
        })?;
        crate::print_serial_log(p);
        return Config::load_text(text, p).map_err(|e| wrap_json_parse_err(e, p, fmt));
    }
    // 官方按扩展名判断输入是否受支持：`-c` 指向未知扩展名时 `core.GetFormat` 直接失败；
    // 显式给了 `-format` 时改在 confloader 阶段报 unsupported extension。
    // `stdin:` 没有扩展名，一律按 json，不参与这项检查。
    if !p.starts_with("stdin:") && crate::pbjson::format_of(p).is_empty() {
        return match crate::configfmt::format_override() {
            Some(_) => Err(format!(
                "infra/conf/serial: failed to read config: &{{Name:{p} Format:{fmt}}} > main/confloader: unsupported config file extension: {p}"
            )),
            None => Err(format!("core: Failed to get format of {p}")),
        };
    }
    if fmt == "json" {
        let raw = crate::pbjson::read_input(p).map_err(|e| {
            let inner = e
                .strip_prefix("failed to load config: ")
                .unwrap_or(&e)
                .to_string();
            format!("infra/conf/serial: failed to read config: &{{Name:{p} Format:json}} > {inner}")
        })?;
        // 非法 UTF-8 字节在值位置：按原始字节报 Go 的 `invalid character '\xNN' …`。
        if let Some(msg) = crate::configfmt::json_non_utf8_error(&raw, "json") {
            return Err(format!(
                "infra/conf/serial: failed to decode config: &{{Name:{p} Format:json}} > {msg}"
            ));
        }
        // 空文件/空 stdin → `failed to read config file > EOF`；纯注释 → `{}`（批次 314）；
        // `xray.json.strict=true` 时不剥注释、空输入报 `failed to parse remote JSON config`（批次 316）
        let text =
            crate::configfmt::decode_json_text(&String::from_utf8_lossy(&raw)).map_err(|e| {
                format!(
                    "infra/conf/serial: failed to decode config: &{{Name:{p} Format:json}} > {e}"
                )
            })?;
        crate::print_serial_log(p);
        return Config::load_text(text, p).map_err(|e| wrap_json_parse_err(e, p, fmt));
    }
    match crate::configfmt::read_config_json(p) {
        Ok((text, _)) => {
            crate::print_serial_log(p);
            Config::load_text(text, p).map_err(|e| wrap_json_parse_err(e, p, fmt))
        }
        Err(crate::configfmt::ConfigReadError::Open(e)) => Err(format!(
            "infra/conf/serial: failed to read config: &{{Name:{p} Format:{fmt}}} > {e}"
        )),
        Err(crate::configfmt::ConfigReadError::Decode(e)) => Err(format!(
            "infra/conf/serial: failed to decode config: &{{Name:{p} Format:{fmt}}} > {e}"
        )),
    }
}

/// `Config::load_text` 的 JSON 解析错误统一成官方错误链（批次 316）：
/// `failed to decode config: &{Name:… Format:json} > failed to read config file|failed to parse remote JSON config > <serde>`
/// （宽松/严格模式前缀不同；serde 措辞与 Go `encoding/json` 的差异一并记录在此）。
pub(crate) fn wrap_json_parse_err(e: String, p: &str, fmt: &str) -> String {
    match e.strip_prefix(&format!("parse {p}: ")) {
        Some(rest) => {
            let prefix = crate::configfmt::json_error_prefix();
            // 严格模式走官方 `json.Unmarshal`，任何错误都**不带**位置串。
            let strict = prefix.ends_with("failed to parse remote JSON config");
            // Go 的位置串直接拼在后面（`failed to read config file at line 1 char 2 > …`），
            // 其余情形用 `> ` 分隔（`failed to read config file > unexpected EOF`）。
            let (rest, sep) = match rest.strip_prefix("at line ") {
                Some(tail) => {
                    if strict {
                        match tail.find(" > ") {
                            Some(i) => (&tail[i + 3..], " > "),
                            None => (rest, " > "),
                        }
                    } else {
                        (rest, " ")
                    }
                }
                None => (rest, " > "),
            };
            format!(
                "infra/conf/serial: failed to decode config: &{{Name:{p} Format:{fmt}}} > {prefix}{sep}{rest}"
            )
        }
        None => e,
    }
}

// 单文件入口；命令行路径走 load_checked_paths。
#[allow(dead_code)]
pub(crate) fn load_checked(path: &str) -> Result<Config, String> {
    load_checked_paths(std::slice::from_ref(&path.to_string()))
}

/// 官方 Build 期错误链包装：`main: failed to load config files: [<files>] > infra/conf: …`。
pub(crate) fn wrap_validate_err(e: String, label: &str) -> String {
    // 官方把「创建 handler 期」的错误另起一条链，不带 load config 前缀。
    if let Some(rest) = e.strip_prefix("CREATE_RAW:") {
        rest.to_string()
    } else if let Some(rest) = e.strip_prefix("CREATE_ANY:") {
        // 只带 `main: failed to create server >` 前缀，不走 proxy/masque 那条。
        format!("main: failed to create server > {rest}")
    } else if let Some(rest) = e.strip_prefix("CREATE:") {
        format!("main: failed to create server > proxy/masque: {rest}")
    } else {
        format!("main: failed to load config files: [{label}] > {e}")
    }
}

/// 是否走 protobuf 通路：`-format protobuf`，或任一配置文件后缀解析成 protobuf（批次 361）。
pub(crate) fn pb_requested(paths: &[String]) -> bool {
    paths
        .iter()
        .any(|p| effective_config_format(p) == "protobuf")
}

/// 官方 `getConfigFormat`：`-format` 非 auto 时优先，否则看扩展名（批次 361）。
///
/// 取值先过官方 `core.GetFormatByExtension` 的别名表：`pb` 与 `protobuf` 等价，
/// `yml`→`yaml`、`jsonc`→`json`，认不出的取值（含 `auto`）一律退回扩展名。
pub(crate) fn effective_config_format(p: &str) -> String {
    let f = format_flag_name();
    if !f.is_empty() {
        return f.to_string();
    }
    crate::configfmt::config_format(p).to_string()
}

/// `-format` 的取值归一化（官方 `GetFormatByExtension(*format)`，空串即 `auto`）。
pub(crate) fn format_flag_name() -> &'static str {
    match FORMAT_FLAG_ARG.lock_ok().as_str() {
        "pb" | "protobuf" => "protobuf",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "json" | "jsonc" => "json",
        _ => "",
    }
}

/// `.pb` 的 `-test` 校验：官方不经 `infra/conf.Build`，错误只有「读文件」「wire 解码」
/// 「创建期类型 id 查不到」三类，链路各不相同。
pub(crate) fn pb_test(paths: &[String]) -> Result<(), String> {
    let label = paths.join(" ");
    let load_err =
        |inner: String| format!("main: failed to load config files: [{label}] > {inner}");
    if paths.len() > 1 {
        return Err(load_err(crate::pbconfig::only_one_error()));
    }
    let p = &paths[0];
    // `stdin:` 是官方的特殊路径：`-c` 缺省、或 confdir 收不到文件时都会落到这里，
    // 直接读标准输入（`pbjson::read_input` 已处理该前缀）。
    let bytes = crate::pbjson::read_input(p).map_err(|e| {
        load_err(
            e.strip_prefix("failed to load config: ")
                .unwrap_or(&e)
                .to_string(),
        )
    })?;
    match crate::pbconfig::check(&bytes) {
        Ok(()) => {}
        Err(crate::pbconfig::PbError::Decode) => {
            return Err(load_err(crate::pbconfig::WIRE_ERROR.to_string()))
        }
        Err(crate::pbconfig::PbError::Create(inner)) => {
            return Err(format!("main: failed to create server > {inner}"))
        }
    }
    // 官方 pb 通路不做 `infra/conf.Build`，但 `-test` 仍会 `core.New` 把各 feature 建起来；
    // 建的过程中撞上的错误与 JSON 通路**文案一致**（实测 `proxy/hysteria: not hysteria
    // transport`、`app/dns: … first path segment in URL cannot contain colon` 两边逐字相同）。
    // 所以这里把 pb 翻译成同一份内部结构后，复用 JSON 通路的创建期检查，而不是只停在
    // wire 解码与类型 id 两步——否则「官方报错、本仓 OK」会被漏掉。
    // 翻译/校验期的错误走 `wrap_validate_err`：`CREATE*` 标记要落成官方的
    // `main: failed to create server > …`，不能被套上 load config 前缀。
    let cfg = translate_pb_config(&bytes, p).map_err(|e| wrap_validate_err(e, &label))?;
    create_phase_checks(&cfg)
}

/// pb → 内部 `Config`：与运行期加载同一套翻译与校验。
fn translate_pb_config(bytes: &[u8], path: &str) -> Result<Config, String> {
    let value = crate::pb2conf::config_from_pb(bytes)?;
    let text = serde_json::to_string(&value).map_err(|e| e.to_string())?;
    let cfg = Config::load_text(text, path)?;
    validate_config(&cfg)?;
    Ok(cfg)
}

/// `-test` 的「创建 feature」阶段检查：官方 `core.New` 会依次建 log / dns / router 等，
/// 顺序决定谁先报错，所以这里的顺序要与 `Command::Test` 的 JSON 分支保持一致。
fn create_phase_checks(cfg: &Config) -> Result<(), String> {
    if let Some(e) = crate::app::validate::log_mask_create_error(cfg) {
        flush_pending_warnings();
        return Err(e);
    }
    flush_create_phase_warnings();
    crate::app::validate::check_masque_servers(cfg)?;
    if let Some(e) = crate::app::dnsconf::dns_servers_startup_error(cfg) {
        return Err(e);
    }
    if let Some(e) = crate::app::dnsconf::dns_script_prepare_error(cfg) {
        return Err(e);
    }
    if let Some(e) = crate::app::validate::router_create_error(cfg) {
        return Err(e);
    }
    let _ = crate::net::route::Router::from_config(cfg);
    Ok(())
}

/// `.pb` 的运行期加载：wire 解码 → JSON 值 → 复用 JSON 通路的 `Config` 构建与校验。
///
/// 官方运行期走 `proto` 注册表把 `xray.core.Config` 展开成 handler，这里等价地
/// 借 `pbjson` 的 schema 把同一份字节 dump 成 JSON，再交给 `Config::load_text`，
/// 保证 `.pb` 与 `.json` 两条入口对同一配置得到同一份内部结构。
pub(crate) fn pb_runtime_config(paths: &[String]) -> Result<Config, String> {
    let label = paths.join(" ");
    let load_err =
        |inner: String| format!("main: failed to load config files: [{label}] > {inner}");
    if paths.len() > 1 {
        return Err(load_err(crate::pbconfig::only_one_error()));
    }
    let p = &paths[0];
    let bytes = crate::pbjson::read_input(p).map_err(|e| {
        load_err(
            e.strip_prefix("failed to load config: ")
                .unwrap_or(&e)
                .to_string(),
        )
    })?;
    // 先跑与 `-test` 同一套结构校验：wire 解码失败、创建期类型 id 查不到的链路
    // 与官方逐字一致，不必等 dump 阶段再报。
    match crate::pbconfig::check(&bytes) {
        Ok(()) => {}
        Err(crate::pbconfig::PbError::Decode) => {
            return Err(load_err(crate::pbconfig::WIRE_ERROR.to_string()))
        }
        Err(crate::pbconfig::PbError::Create(inner)) => {
            return Err(format!("main: failed to create server > {inner}"))
        }
    }
    let value = crate::pb2conf::config_from_pb(&bytes).map_err(load_err)?;
    let text = serde_json::to_string(&value).map_err(|e| load_err(e.to_string()))?;
    // 排障用：`RXRAY_PB_DEBUG=1` 时把 pb 翻译出的中间 JSON 打到 stderr。
    if std::env::var_os("RXRAY_PB_DEBUG").is_some() {
        eprintln!("{text}");
    }
    let cfg = Config::load_text(text, p).map_err(load_err)?;
    validate_config(&cfg).map_err(|e| wrap_validate_err(e, &label))?;
    Ok(cfg)
}

/// 单文件 / 多文件统一的加载入口（批次 312 起支持 `-c a.json -c b.json` 合并）。
pub(crate) fn load_checked_paths(paths: &[String]) -> Result<Config, String> {
    let label = paths.join(" ");
    // 官方 `core.LoadConfig`：扩展名解析不出格式的文件直接报 `core: Failed to get format of <file>`
    for p in paths {
        if crate::configfmt::config_format(p).is_empty() {
            return Err(format!(
                "main: failed to load config files: [{label}] > core: Failed to get format of {p}"
            ));
        }
    }
    let cfg = (if paths.len() <= 1 {
        load_single_config(&paths[0])
    } else {
        // 逐文件的 `Reading config` 由 `load_merged_logged` 在**解码成功后**打印（verbose=true）。
        // 注意：这里的错误也必须带上 `main: failed to load config files: [...]` 前缀——
        // 用 `?` 会绕过外层统一的 `map_err`，官方多文件报错是带前缀的。
        let (merged, logs) = crate::mergeconf::load_merged_logged(paths, true).map_err(|e| {
            if e.starts_with("main: failed to load config files") {
                e
            } else {
                format!("main: failed to load config files: [{label}] > {e}")
            }
        })?;
        for line in &logs {
            print_conf_info(line);
        }
        let text = serde_json::to_string(&merged).map_err(|e| e.to_string())?;
        Config::load_text(text, &label)
    })
    .map_err(|e| format!("main: failed to load config files: [{label}] > {e}"))?;
    validate_config(&cfg).map_err(|e| wrap_validate_err(e, &label))?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `-format` 的取值按官方 `GetFormatByExtension` 归一：`pb`≡`protobuf`、
    /// `yml`→`yaml`、`jsonc`→`json`，认不出的取值等同 `auto`（返回空串）。
    #[test]
    fn format_flag_aliases() {
        let probe = |v: &str, p: &str| {
            *FORMAT_FLAG_ARG.lock_ok() = v.to_string();
            (format_flag_name(), effective_config_format(p))
        };
        assert_eq!(probe("pb", "x.json"), ("protobuf", "protobuf".to_string()));
        assert_eq!(
            probe("protobuf", "x.json"),
            ("protobuf", "protobuf".to_string())
        );
        assert_eq!(probe("yml", "x.json"), ("yaml", "yaml".to_string()));
        assert_eq!(probe("jsonc", "x.pb"), ("json", "json".to_string()));
        // auto / 未知取值 → 退回扩展名
        assert_eq!(probe("auto", "x.json"), ("", "json".to_string()));
        assert_eq!(probe("auto", "x.pb"), ("", "protobuf".to_string()));
        assert_eq!(probe("bogus", "x.toml"), ("", "toml".to_string()));
        *FORMAT_FLAG_ARG.lock_ok() = "auto".to_string();
    }

    #[test]
    fn compare_versions_equal_with_padding() {
        assert_eq!(compare_versions("1.2.3", "1.2.3").unwrap(), 0);
        assert_eq!(compare_versions("1.2", "1.2.0").unwrap(), 0);
        assert_eq!(compare_versions("1", "1.0.0").unwrap(), 0);
        assert_eq!(compare_versions("1.2.3.0", "1.2.3").unwrap(), 0);
    }

    #[test]
    fn compare_versions_less_than() {
        assert_eq!(compare_versions("1.2.3", "1.2.4").unwrap(), -1);
        // 逐段整数比较：1.9 < 1.10（字符串字典序会误判成 1.9 > 1.10）。
        assert_eq!(compare_versions("1.9", "1.10").unwrap(), -1);
        assert_eq!(compare_versions("1.0.0", "2.0.0").unwrap(), -1);
        assert_eq!(compare_versions("1.2.3", "1.2.3.4").unwrap(), -1);
    }

    #[test]
    fn compare_versions_greater_than() {
        assert_eq!(compare_versions("2.0.0", "1.9.9").unwrap(), 1);
        assert_eq!(compare_versions("1.10.0", "1.9.0").unwrap(), 1);
        assert_eq!(compare_versions("1.2.3.4", "1.2.3").unwrap(), 1);
    }

    #[test]
    fn compare_versions_invalid_component_errors() {
        let e = compare_versions("1.x.0", "1.0.0").unwrap_err();
        assert!(e.contains("invalid version component x"), "{e}");
        let e2 = compare_versions("1.0", "a.b").unwrap_err();
        assert!(e2.contains("invalid version component a"), "{e2}");
        assert!(compare_versions("", "1.0").is_err());
    }

    #[test]
    fn compare_versions_leading_zeros_numeric() {
        // Rust 整数解析接受前导零，"1.02" 按 2 比较。
        assert_eq!(compare_versions("1.02", "1.2").unwrap(), 0);
    }

    #[test]
    fn multi_file_load_error_carries_prefix() {
        // 多文件加载的错误走的是 `mergeconf` 的裸错误，必须补回官方前缀，
        // 否则 `-test` 输出会少一层 `main: failed to load config files: [...]`。
        let paths = vec![
            "/nonexistent-rxray/a.json".to_string(),
            "/nonexistent-rxray/b.json".to_string(),
        ];
        let err = load_checked_paths(&paths).unwrap_err();
        assert!(
            err.starts_with(
                "main: failed to load config files: [/nonexistent-rxray/a.json /nonexistent-rxray/b.json] > "
            ),
            "{err}"
        );
        // 不能重复包前缀。
        assert_eq!(
            err.matches("main: failed to load config files").count(),
            1,
            "{err}"
        );
    }

    #[test]
    fn wrap_json_parse_err_wraps_prefixed() {
        let out = wrap_json_parse_err(
            "parse /tmp/c.json: unexpected token".to_string(),
            "/tmp/c.json",
            "json",
        );
        assert!(out.starts_with(
            "infra/conf/serial: failed to decode config: &{Name:/tmp/c.json Format:json} > "
        ));
        let parts: Vec<&str> = out.split(" > ").collect();
        assert_eq!(parts.len(), 3, "{out}");
        assert!(parts[1].contains("failed to"));
        assert_eq!(parts[2], "unexpected token");
    }

    #[test]
    fn wrap_json_parse_err_passthrough_without_prefix() {
        let e = "some other error".to_string();
        assert_eq!(wrap_json_parse_err(e.clone(), "/tmp/c.json", "json"), e);
    }

    #[test]
    fn wrap_validate_err_create_raw() {
        // 注意：strip_prefix 保留冒号后的前导空格，当前实现原样返回。
        assert_eq!(
            wrap_validate_err("CREATE_RAW: bad".to_string(), "l"),
            " bad"
        );
    }

    #[test]
    fn wrap_validate_err_create_any() {
        assert_eq!(
            wrap_validate_err("CREATE_ANY: bad".to_string(), "l"),
            "main: failed to create server >  bad"
        );
    }

    #[test]
    fn wrap_validate_err_create() {
        assert_eq!(
            wrap_validate_err("CREATE: bad".to_string(), "l"),
            "main: failed to create server > proxy/masque:  bad"
        );
    }

    #[test]
    fn wrap_validate_err_default_load_chain() {
        assert_eq!(
            wrap_validate_err("boom".to_string(), "a.json b.json"),
            "main: failed to load config files: [a.json b.json] > boom"
        );
    }
}
