//! 多配置文件合并：对齐官方 `infra/conf.Config.Override`（批次 312）。
//!
//! 官方 `-c a.json -c b.json` / `-confdir <dir>` 的语义是：逐个文件 decode 成
//! `conf.Config`，第一个文件作基底，后续文件逐个 `Override` 进去：
//!
//! - 单值 section（log / routing / dns / transport / policy / api / metrics / stats /
//!   reverse / fakeDns / observatory / burstObservatory / version / geodata）：后者
//!   非 nil 就整体替换；
//! - `env`：按键逐个合并（`EnvConfig.Override`）；
//! - `inbounds[]`：按 `tag` 命中则原位替换，否则 append；
//! - `outbounds[]`：按 `tag` 命中则原位替换，否则**前插**（文件名小写含 `tail` 时改 append）；
//! - 其余键官方 `conf.Config` 没有对应字段，解码期直接丢弃。
//!
//! `-dump` 的输出去掉了官方反射序列化补出来的零值字段，但顶层
//! section 集合、数组顺序、键序（字母序）与官方一致。

use serde_json::{Map, Value};

/// 官方 `conf.Config` 的顶层 `json` 名（未识别的 section 解码即丢弃）。
const TOP_SECTIONS: &[&str] = &[
    "api",
    "dns",
    "env",
    "fakeDns",
    "geodata",
    "inbounds",
    "log",
    "metrics",
    "observatory",
    "burstObservatory",
    "outbounds",
    "policy",
    "reverse",
    "routing",
    "stats",
    "transport",
    "version",
];

/// `Override` 里「后者非 nil 即整体替换」的 section。
const SINGLE_SECTIONS: &[&str] = &[
    "log",
    "routing",
    "dns",
    "transport",
    "policy",
    "api",
    "metrics",
    "stats",
    "reverse",
    "fakeDns",
    "observatory",
    "burstObservatory",
    "version",
    "geodata",
];

/// 顶层过滤：只保留官方 `conf.Config` 认识的键；`null` 的 section 是 Go 的 nil
/// （dump 不输出），`[]` 的 inbounds/outbounds 是空 slice（dump 输出 `[]`）。
fn filter_top(v: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(obj) = v.as_object() else {
        return out;
    };
    // 官方 `encoding/json` 对 struct 字段名大小写不敏感（`Outbounds` / `LOG` 都算），
    // 同一个 section 出现多次时按输入顺序由后者覆盖（`null` 覆盖成 nil 后不输出）。
    for (k, val) in obj {
        let Some(section) = TOP_SECTIONS
            .iter()
            .find(|n| **n == k.as_str())
            .or_else(|| TOP_SECTIONS.iter().find(|n| n.eq_ignore_ascii_case(k)))
        else {
            continue;
        };
        if val.is_null() {
            out.remove(*section);
            continue;
        }
        out.insert((*section).to_string(), val.clone());
    }
    out
}

fn tag_of(v: &Value) -> &str {
    v.get("tag").and_then(Value::as_str).unwrap_or("")
}

fn merge_tagged(
    acc: &mut Map<String, Value>,
    o: &Map<String, Value>,
    key: &str,
    prepend_new: bool,
    file: &str,
    logs: &mut Vec<String>,
) {
    let Some(Value::Array(items)) = o.get(key) else {
        return;
    };
    // 官方 `if len(o.InboundConfigs) > 0`：空数组不动基底。
    if items.is_empty() {
        return;
    }
    if !acc.contains_key(key) {
        acc.insert(key.to_string(), Value::Array(Vec::new()));
    }
    let Some(Value::Array(list)) = acc.get_mut(key) else {
        return;
    };
    let tail = file.to_ascii_lowercase().contains("tail");
    let what = if key == "inbounds" {
        "inbound"
    } else {
        "outbound"
    };
    let mut prepends: Vec<Value> = Vec::new();
    for item in items {
        let t = tag_of(item);
        match list.iter().position(|x| tag_of(x) == t) {
            Some(idx) => {
                list[idx] = item.clone();
                logs.push(format!("[{file}] updated {what} with tag: {t}"));
            }
            None if prepend_new && !tail => {
                logs.push(format!("[{file}] prepend {what} with tag: {t}"));
                prepends.push(item.clone())
            }
            None => {
                logs.push(format!("[{file}] appended {what} with tag: {t}"));
                list.push(item.clone())
            }
        }
    }
    if !prepends.is_empty() {
        let mut merged: Vec<Value> = prepends;
        merged.append(list);
        *list = merged;
    }
}

fn override_into(
    acc: &mut Map<String, Value>,
    o: &Map<String, Value>,
    file: &str,
    logs: &mut Vec<String>,
) {
    for key in SINGLE_SECTIONS {
        if let Some(v) = o.get(*key) {
            if !v.is_null() {
                acc.insert((*key).to_string(), v.clone());
            }
        }
    }
    if let Some(Value::Object(env)) = o.get("env").or_else(|| {
        o.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("env"))
            .map(|(_, v)| v)
    }) {
        let slot = acc
            .entry("env".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(m) = slot {
            for (k, v) in env {
                m.insert(k.clone(), v.clone());
            }
        }
    }
    merge_tagged(acc, o, "inbounds", false, file, logs);
    merge_tagged(acc, o, "outbounds", true, file, logs);
}

/// 合并多个已解析的配置文件；`files` 的顺序就是命令行顺序。返回合并结果与官方
/// `Override` 期间会打出的 `infra/conf: [<file>] updated/appended/prepend ...` 日志。
pub fn merge_configs_logged(files: &[(String, Value)]) -> (Value, Vec<String>) {
    let mut acc: Option<Map<String, Value>> = None;
    let mut logs: Vec<String> = Vec::new();
    for (name, v) in files {
        let part = filter_top(v);
        match acc.as_mut() {
            None => acc = Some(part),
            Some(a) => override_into(a, &part, name, &mut logs),
        }
    }
    (Value::Object(acc.unwrap_or_default()), logs)
}

/// 只要合并结果（日志被丢弃）。
pub fn merge_configs(files: &[(String, Value)]) -> Value {
    merge_configs_logged(files).0
}

/// 官方 `infra/conf/serial: failed to decode config: &{Name:x Format:json} > …` 文案。
fn decode_error(path: &str, format: &str, err: &str) -> String {
    format!("infra/conf/serial: failed to decode config: &{{Name:{path} Format:{format}}} > {err}")
}

/// 读文件 → `serde_json::Value` → 合并；错误文案按官方 dump 的链复刻。
pub fn load_merged(paths: &[String]) -> Result<Value, String> {
    load_merged_inner(paths, false, false).map(|(v, _, _)| v)
}

/// 官方 `core.GetMergedConfig`（`-dump`）：格式只按扩展名判断，`-format` 不参与。
pub fn load_merged_by_ext(paths: &[String]) -> Result<(Value, Option<Vec<String>>), String> {
    load_merged_inner(paths, false, true).map(|(v, _, rules)| (v, rules))
}

/// 同上，但把 `Override` 期间的 Info 日志一并返回（`run`/`-test` 需要逐行打印）。
pub fn load_merged_logged(paths: &[String], verbose: bool) -> Result<(Value, Vec<String>), String> {
    load_merged_inner(paths, verbose, false).map(|(v, logs, _)| (v, logs))
}

fn load_merged_inner(
    paths: &[String],
    verbose: bool,
    by_ext: bool,
) -> Result<(Value, Vec<String>, Option<Vec<String>>), String> {
    let mut files: Vec<(String, Value)> = Vec::with_capacity(paths.len());
    // 官方 `routing.rules` 是 `[]json.RawMessage`：dump 时整段回显原始字节（只重排空白）。
    // 合并时后文件的 `rules` 整段覆盖前文件，所以这里保留**最后一次**出现的原文。
    let mut rules_raw: Option<Vec<String>> = None;
    for p in paths {
        // 官方 `mergeConfigs` 是**先打 `Reading config` 再读文件**：文件读不到/解码失败时
        // 这一行同样已经在 stdout 上（实测 `-test -c a.json -c nope.json` 会先打两行）。
        if verbose {
            crate::print_serial_log(p);
        }
        let fmt = if by_ext {
            crate::configfmt::config_format_by_ext(p)
        } else {
            crate::configfmt::config_format(p)
        };
        let read = if by_ext {
            crate::configfmt::read_config_json_by_ext(p)
        } else {
            crate::configfmt::read_config_json(p)
        };
        let (json_text, fmt) = match read {
            Ok(x) => x,
            Err(crate::configfmt::ConfigReadError::Open(e)) => {
                return Err(format!(
                    "infra/conf/serial: failed to read config: &{{Name:{p} Format:{fmt}}} > {e}"
                ))
            }
            Err(crate::configfmt::ConfigReadError::Decode(e)) => {
                return Err(decode_error(p, fmt, &e))
            }
        };
        // JSONC 注释剥离与单文件 `Config::load` 走同一套 `infra/conf/json.Reader`
        let cleaned =
            crate::configfmt::decode_json_text(&json_text).map_err(|e| decode_error(p, fmt, &e))?;
        // 官方 `-dump` 与 `-test`/`run` 共用 `serial.DecodeJSONConfig`：Go 类型错误
        // （`cannot unmarshal … into Go struct field Config.…`）在解码期就报（批次 318）。
        // YAML/TOML 的报错形态不同（位置基于各自语法），暂不在此覆盖。
        // yaml/toml 也是「先转成 JSON 再 Unmarshal」（官方的 `YAMLToJSON`/`TOML→map`），
        // 因此同一套解码期检查作用在转换后的 JSON 文本上，`Format:` 仍是原格式。
        // 语法错优先（同 `load_text`）：官方扫描阶段直接返回语法错，类型错被覆盖。
        // 官方用流式 `json.Decoder`：只解第一个 JSON 值，尾部垃圾不校验。
        // 嵌套深度先按官方 `encoding/json` 的 10000 上限预检（与 `Config::load_text` 同口径）：
        // serde 默认 128 层会在这条 `-dump` 路径上提前报 `recursion limit exceeded`。
        if let Some((line, ch)) = crate::config::json_depth_overflow(&cleaned, 10_000) {
            let body = format!(
                "infra/conf/serial: failed to read config file at line {line} char {ch} > exceeded max depth"
            );
            return Err(decode_error(p, fmt, &body));
        }
        let mut de = serde_json::Deserializer::from_str(&cleaned);
        // 预检已挡掉 >10000 层，放开 serde 的 128 层限制；深链走 serde_stacker 的堆栈，
        // 避免默认线程栈溢出（与 `Config::load_text` 一致）。
        de.disable_recursion_limit();
        // 同 `Config::load_text`：保留重复键并按 Go `encoding/json` 的合并语义还原。
        let mut v: Value = <crate::configfmt::GoNode as serde::Deserialize>::deserialize(
            serde_stacker::Deserializer::new(&mut de),
        )
        .map(|node| node.into_value_resolved())
        .map_err(|e| {
            // 与 `-test` 共用 Go `encoding/json` 的措辞（位置串按 findOffset 语义）。
            let detail =
                crate::config::go_json_syntax_error(&cleaned, &e).unwrap_or_else(|| e.to_string());
            // Go 的位置串直接拼在 `failed to read config file` 之后（`… file at line 1 char 2 > …`），
            // 无位置信息时才用 `> ` 分隔。
            let prefix = crate::configfmt::json_error_prefix();
            // strict 走官方 `json.Unmarshal`：错误文案本身**不带**位置串，前缀也不同。
            let strict = prefix.ends_with("failed to parse remote JSON config");
            let body = if strict {
                let tail = detail
                    .split_once(" > ")
                    .map(|(_, t)| t.to_string())
                    .unwrap_or(detail);
                format!("{prefix} > {tail}")
            } else {
                match detail.strip_prefix("at line ") {
                    Some(_) => {
                        format!("infra/conf/serial: failed to read config file {detail}")
                    }
                    None => format!("{prefix} > {detail}"),
                }
            };
            decode_error(p, fmt, &body)
        })?;
        // `inbounds[].port` 是 `PortList`：官方按同名键逐个 append 区间，而 Value 解析会把
        // 重复键折叠成最后一个值。这里按 AST 原文重新合并（`"port": 10800, "port": 10801`
        // → `"10800,10801"`），保证 dump 回显一致。
        if let Value::Object(m) = &mut v {
            if let Some(Value::Array(items)) = m.get_mut("inbounds") {
                for (idx, text) in crate::jsonspan::inbound_port_appends(&cleaned) {
                    if let Some(Value::Object(el)) = items.get_mut(idx) {
                        el.retain(|k, _| !k.eq_ignore_ascii_case("port"));
                        el.insert("port".to_string(), port_value(&text));
                    }
                }
            }
        }
        // `h2Params` / xdrive `template` 在官方是 `json.RawMessage`：`convert pb` 写的是
        // 源文件原文（含缩进），这里按「紧凑文本 → 原文」登记，供 confpb 回查。
        crate::conf::rawjson::record_from_source(&cleaned);
        // strict 走官方 `json.Unmarshal`：整个输入必须恰好是一个值，尾部多出的 token 报
        // `<前缀> > invalid character '/' after top-level value`，且不带位置串。
        if crate::configfmt::strict_json_enabled() {
            de.end().map_err(|e| {
                let detail = crate::config::go_json_syntax_error(&cleaned, &e)
                    .unwrap_or_else(|| e.to_string());
                let tail = detail
                    .split_once(" > ")
                    .map(|(_, t)| t.to_string())
                    .unwrap_or(detail);
                decode_error(
                    p,
                    fmt,
                    &format!("{} > {tail}", crate::configfmt::json_error_prefix()),
                )
            })?;
        }
        // 语法合法后再判解码期的 Go 类型错误（解码期检查批次 236/245/279/318）。
        // 官方按 JSON 键序解码：observatory duration 字段若出现在出错的字段之前，
        // `invalid duration` 先报（与 `Config::load_text` 同一套先后规则）。
        let dur_span = crate::config::observatory_duration_span(&cleaned);
        if let Some((pos, msg)) = crate::config::decode_span_error_pos(&cleaned, p) {
            if let Some((dpos, dmsg)) = &dur_span {
                if *dpos < pos {
                    return Err(crate::config::observatory_decode_chain(dmsg.clone(), p));
                }
            }
            return Err(msg);
        }
        if let Some((_dpos, dmsg)) = dur_span {
            return Err(crate::config::observatory_decode_chain(dmsg, p));
        }
        // 官方 dump 与 `-test` 共用 `serial.DecodeJSONConfig`：`Int32Range` 字段在解码期
        // 就校验（本仓 `-test` 靠 typed 解码撞上，dump 只解 Value，这里定点补）。
        if let Some(msg) = crate::jsonspan::int_range_decode_error(&cleaned) {
            let body = format!("{} > {msg}", crate::configfmt::json_error_prefix());
            return Err(decode_error(p, fmt, &body));
        }
        // 注意：不能用 `serde_json::from_value::<Config>` 补齐字段级校验——本仓 Config 是
        // 严格 typed 结构，而官方 dump 解码对绝大多数字段宽容（`json.RawMessage` /
        // `interface{}`），整体 typed 解析会让 161 条官方 dump 通过的配置变成本仓报错。
        // `Int32Range` 这类需要定点校验的字段另走 `jsonspan::int_range_decode_error`。
        // 顶层不是对象（`conf.Config` 是 struct）：官方 dump 与 `-test` 共用同一解码链，
        // 错误串是 `failed to read config file[ at line L char C] > json: cannot unmarshal …`。
        if let Some(msg) = crate::config::go_json_top_type_error(&cleaned, &v) {
            let body = if msg.starts_with("at line ") {
                format!("infra/conf/serial: failed to read config file {msg}")
            } else {
                format!("infra/conf/serial: failed to read config file > {msg}")
            };
            return Err(decode_error(p, fmt, &body));
        }
        if let Some(err) = crate::config::observatory_decode_error(&v) {
            return Err(decode_error(
                p,
                fmt,
                &format!("infra/conf/serial: failed to read config file > {err}"),
            ));
        }
        if let Some(rs) = crate::jsonspan::routing_rules_reprint(&cleaned) {
            rules_raw = Some(rs);
        }
        files.push((p.clone(), v));
    }
    let (merged, logs) = merge_configs_logged(&files);
    Ok((merged, logs, rules_raw))
}

/// 官方 `encoding/json` 只对「struct → map」的层做键排序，`json.RawMessage`
/// 子树原样输出。这里递归排序，遇到 raw 字段（settings / proxySettings /
/// routing.rules / transport）整棵子树保序。
fn sort_for_dump(v: &Value, raw: bool) -> Value {
    match v {
        Value::Array(items) => Value::Array(items.iter().map(|i| sort_for_dump(i, raw)).collect()),
        Value::Object(m) if !raw => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                let child_raw = matches!(
                    k.as_str(),
                    // 官方这几个字段是 `json.RawMessage`：原样回显，键序就是配置里的顺序。
                    // `header` 是 `TCPConfig.HeaderConfig`（`acceptProxyProtocol` 才走 struct）。
                    "settings" | "proxySettings" | "rules" | "transport" | "header" | "h2Params"
                        // `mux` 是 `OutboundDetourConfig.LegacyMux`（`json.RawMessage`），
                        // 键序同样原样回显。
                        | "mux"
                        // `reverse` 是 `*json.RawMessage`，同样原样回显。
                        | "reverse"
                );
                out.insert(k.clone(), sort_for_dump(&m[k], child_raw));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// 官方 `conf.LogConfig` 的反射输出：`access`/`error`/`maskAddress` 是空串就跳过，
/// `dnsLog` 是 bool（false 也输出），`loglevel` 输入按 `json:"logLevel"` 规范化。
fn normalize_log(v: &Value) -> Value {
    // `LogConfig` 的键序是字母序：access / dnsLog / error / logLevel / maskAddress
    let mut out = Map::new();
    let key = "access";
    if let Some(s) = v.get(key).and_then(Value::as_str) {
        if !s.is_empty() {
            out.insert(key.to_string(), Value::String(s.to_string()));
        }
    }
    out.insert(
        "dnsLog".to_string(),
        v.get("dnsLog").cloned().unwrap_or(Value::Bool(false)),
    );
    let key = "error";
    if let Some(s) = v.get(key).and_then(Value::as_str) {
        if !s.is_empty() {
            out.insert(key.to_string(), Value::String(s.to_string()));
        }
    }
    let lvl = v
        .get("logLevel")
        .or_else(|| v.get("loglevel"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !lvl.is_empty() {
        out.insert("logLevel".to_string(), Value::String(lvl.to_string()));
    }
    let key = "maskAddress";
    if let Some(s) = v.get(key).and_then(Value::as_str) {
        if !s.is_empty() {
            out.insert(key.to_string(), Value::String(s.to_string()));
        }
    }
    Value::Object(out)
}

/// 官方 `reflect.MarshalToJson` 的输出形态：4 空格缩进、map 键按字母序、末尾换行、
/// 不转义 HTML。零值字段的补全不在本批范围内。
pub fn dump_text(v: &Value, rules_raw: Option<&[String]>) -> String {
    // 先按官方反射序列化规则补全零值字段 / 丢未知键，再做键序与 log 规范化。
    let normalized = crate::dumpnorm::normalize(v);
    // `routing.rules` 是 `[]json.RawMessage`：整段回显原始字节（只重排空白）。这里先把
    // 该数组换成占位串，序列化后连同缩进一起替换回原文。
    let placeholder = "\u{1}rxray-rules\u{1}";
    let with_ph = match (rules_raw, &normalized) {
        (Some(_), Value::Object(m)) => {
            let mut m2 = m.clone();
            if let Some(Value::Object(r)) = m2.get("routing").cloned() {
                if r.contains_key("rules") {
                    let mut r2 = r.clone();
                    r2.insert("rules".to_string(), Value::String(placeholder.to_string()));
                    m2.insert("routing".to_string(), Value::Object(r2));
                }
            }
            Value::Object(m2)
        }
        _ => normalized.clone(),
    };
    let v = &with_ph;
    // 顶层键按字母序；log 走官方 `LogConfig` 的规范化；其余按 struct→map 的排序规则递归。
    let sorted = match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                let val = match k.as_str() {
                    "log" => normalize_log(&m[k]),
                    // 顶层 `reverse` 整段是 `*json.RawMessage`：整棵子树保序。
                    "reverse" => sort_for_dump(&m[k], true),
                    _ => sort_for_dump(&m[k], false),
                };
                out.insert(k.clone(), val);
            }
            Value::Object(out)
        }
        other => other.clone(),
    };
    let mut buf: Vec<u8> = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    let _ = serde::Serialize::serialize(&sorted, &mut ser);
    let s = String::from_utf8(buf).unwrap_or_default();
    // Go `encoding/json` 会把 U+2028/U+2029 转义成 `\u2028`/`\u2029`（JS 里属于换行符），
    // serde_json 不转义，这里补齐。
    let mut s = s
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    // 占位串在 serde 输出里是 `"\u0001rxray-rules\u0001"`（控制字符被转义）。
    if let Some(els) = rules_raw {
        let rendered = render_rules(els);
        s = s.replace("\"\\u0001rxray-rules\\u0001\"", &rendered);
    }
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// `PortList` 合并结果的 Value 形态：无逗号且全数字时是数字，否则是 `"a-b,c"` 字符串。
fn port_value(text: &str) -> Value {
    if !text.contains(',') && text.bytes().all(|b| b.is_ascii_digit()) && !text.is_empty() {
        if let Ok(n) = text.parse::<u64>() {
            return Value::from(n);
        }
    }
    Value::String(text.to_string())
}

/// `routing.rules` 数组的官方回显形态：元素前 12 空格缩进、闭括号 8 空格。
fn render_rules(els: &[String]) -> String {
    if els.is_empty() {
        return "[]".to_string();
    }
    let body: Vec<String> = els.iter().map(|e| format!("            {e}")).collect();
    format!("[\n{}\n        ]", body.join(",\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn merged(files: &[(&str, Value)]) -> Value {
        let owned: Vec<(String, Value)> = files
            .iter()
            .map(|(n, v)| (n.to_string(), v.clone()))
            .collect();
        merge_configs(&owned)
    }

    fn tags(v: &Value, key: &str) -> Vec<String> {
        v[key]
            .as_array()
            .map(|a| a.iter().map(|x| tag_of(x).to_string()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn single_sections_take_the_last_non_null() {
        let out = merged(&[
            (
                "a.json",
                json!({"log": {"loglevel": "warning"}, "dns": {"servers": ["1.1.1.1"]}}),
            ),
            ("b.json", json!({"log": {"loglevel": "debug"}})),
        ]);
        assert_eq!(out["log"]["loglevel"], "debug");
        // b.json 没有 dns，基底的 dns 保留
        assert_eq!(out["dns"]["servers"][0], "1.1.1.1");
    }

    #[test]
    fn null_section_does_not_override_and_is_dropped() {
        let out = merged(&[
            ("a.json", json!({"log": {"loglevel": "warning"}})),
            ("b.json", json!({"log": null, "routing": null})),
        ]);
        assert_eq!(out["log"]["loglevel"], "warning");
        assert!(out.get("routing").is_none());
    }

    #[test]
    fn env_is_merged_by_key() {
        let out = merged(&[
            ("a.json", json!({"env": {"A": "1", "B": "1"}})),
            ("b.json", json!({"env": {"B": "2"}})),
        ]);
        assert_eq!(out["env"]["A"], "1");
        assert_eq!(out["env"]["B"], "2");
    }

    #[test]
    fn inbound_same_tag_replaced_others_appended() {
        let out = merged(&[
            (
                "a.json",
                json!({"inbounds": [
                    {"tag": "i1", "port": 1, "protocol": "socks"},
                    {"tag": "i2", "port": 2, "protocol": "http"},
                ]}),
            ),
            (
                "b.json",
                json!({"inbounds": [
                    {"tag": "i2", "port": 99, "protocol": "http"},
                    {"tag": "i3", "port": 3, "protocol": "socks"},
                ]}),
            ),
        ]);
        assert_eq!(tags(&out, "inbounds"), ["i1", "i2", "i3"]);
        assert_eq!(out["inbounds"][1]["port"], 99);
    }

    #[test]
    fn outbound_new_tags_are_prepended() {
        // 官方 `Override`：outbounds 里没命中的新 tag 前插（实测 b 的 blackhole 排在 a 的 freedom 前）。
        let out = merged(&[
            (
                "a.json",
                json!({"outbounds": [{"tag": "freedom", "protocol": "freedom"}]}),
            ),
            (
                "b.json",
                json!({"outbounds": [{"tag": "block", "protocol": "blackhole"}]}),
            ),
        ]);
        assert_eq!(tags(&out, "outbounds"), ["block", "freedom"]);
    }

    #[test]
    fn outbound_same_tag_replaced_in_place() {
        let out = merged(&[
            (
                "a.json",
                json!({"outbounds": [
                    {"tag": "proxy", "protocol": "freedom"},
                    {"tag": "direct", "protocol": "freedom"},
                ]}),
            ),
            (
                "b.json",
                json!({"outbounds": [{"tag": "proxy", "protocol": "blackhole"}]}),
            ),
        ]);
        assert_eq!(tags(&out, "outbounds"), ["proxy", "direct"]);
        assert_eq!(out["outbounds"][0]["protocol"], "blackhole");
    }

    #[test]
    fn tail_file_appends_instead_of_prepending() {
        let out = merged(&[
            (
                "a.json",
                json!({"inbounds": [{"tag": "a", "port": 1, "protocol": "socks"}]}),
            ),
            (
                "b-tail.json",
                json!({"outbounds": [{"tag": "x", "protocol": "freedom"}], "inbounds": [{"tag": "b", "port": 2, "protocol": "socks"}]}),
            ),
        ]);
        // inbounds 永远 append；outbounds 的 tail 语义只影响 outbounds
        assert_eq!(tags(&out, "inbounds"), ["a", "b"]);
        let out2 = merged(&[
            (
                "a.json",
                json!({"outbounds": [{"tag": "o1", "protocol": "freedom"}]}),
            ),
            (
                "b-tail.json",
                json!({"outbounds": [{"tag": "o2", "protocol": "blackhole"}]}),
            ),
        ]);
        assert_eq!(tags(&out2, "outbounds"), ["o1", "o2"]);
    }

    #[test]
    fn empty_array_keeps_base_and_unknown_sections_dropped() {
        let out = merged(&[
            (
                "a.json",
                json!({"inbounds": [{"tag": "i1", "port": 1, "protocol": "socks"}], "foo": 1}),
            ),
            (
                "b.json",
                json!({"inbounds": [], "outbounds": [], "bar": {"x": 1}}),
            ),
        ]);
        assert_eq!(tags(&out, "inbounds"), ["i1"]);
        assert!(out.get("foo").is_none());
        assert!(out.get("bar").is_none());
    }

    #[test]
    fn same_section_keys_fold_in_input_order() {
        // 大小写不同的同名 section 都落到规范字段，按输入顺序后者覆盖；`null` 覆盖成 nil。
        let m = filter_top(&json!({
            "log": {"loglevel": "warning"},
            "LOG": {"loglevel": "error"}
        }));
        assert_eq!(m["log"]["loglevel"], json!("error"));
        let m = filter_top(&json!({
            "LOG": {"loglevel": "error"},
            "log": {"loglevel": "warning"}
        }));
        assert_eq!(m["log"]["loglevel"], json!("warning"));
        let m = filter_top(&json!({"LOG": {"loglevel": "error"}, "log": null}));
        assert!(m.get("log").is_none());
        let m = filter_top(&json!({"Outbounds": [], "outbounds": null}));
        assert!(m.get("outbounds").is_none());
    }

    #[test]
    fn dump_sorts_struct_layers_but_keeps_raw_subtrees() {
        // struct → map 的层（顶层、inbounds 元素、嵌套 struct）按字母序；RawMessage 子树保序。
        let v = json!({"routing": {"script": "x", "rules": [{"type": "field", "a": 1}]}, "log": {"loglevel": "warning"}});
        let text = dump_text(&v, None);
        assert!(text.starts_with("{\n    \"log\""), "{text}");
        // rules 元素是 RawMessage：键序原样（type 在 a 前）
        let ti = text.find("\"type\"").unwrap();
        let ai = text.find("\"a\"").unwrap();
        assert!(ti < ai, "{text}");

        let raw = json!({"inbounds": [{"protocol": "socks", "tag": "t", "port": 1234, "settings": {"z": 1, "a": 2}}]});
        let text = dump_text(&raw, None);
        // 元素键排序（port < protocol < settings < tag），settings 内部原样保序
        assert!(
            text.contains("\"port\": 1234,\n            \"protocol\": \"socks\""),
            "{text}"
        );
        assert!(
            text.contains("\"z\": 1,\n                \"a\": 2"),
            "{text}"
        );
    }

    #[test]
    fn log_section_is_normalised_like_the_official_reflection() {
        let out = merged(&[(
            "a.json",
            json!({"log": {"loglevel": "warning", "access": "none", "dnsLog": true}}),
        )]);
        let text = dump_text(&out, None);
        assert!(text.contains("\"dnsLog\": true"), "{text}");
        assert!(text.contains("\"logLevel\": \"warning\""), "{text}");
        assert!(!text.contains("loglevel"), "{text}");
    }

    #[test]
    fn merge_logs_match_the_official_info_lines() {
        let owned = vec![
            (
                "a.json".to_string(),
                json!({"inbounds": [{"tag": "i1", "port": 1, "protocol": "socks"}], "outbounds": [{"tag": "o1", "protocol": "freedom"}]}),
            ),
            (
                "b.json".to_string(),
                json!({"inbounds": [{"tag": "i2", "port": 2, "protocol": "http"}], "outbounds": [{"tag": "o2", "protocol": "blackhole"}]}),
            ),
        ];
        let (_, logs) = merge_configs_logged(&owned);
        assert_eq!(
            logs,
            [
                "[b.json] appended inbound with tag: i2",
                "[b.json] prepend outbound with tag: o2",
            ]
        );
    }
}

#[cfg(test)]
mod mergeconf_dump_escape_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dump_escapes_u2028_and_u2029_like_go_json() {
        // Go `encoding/json` 把 U+2028/U+2029 转义（JS 里的换行符），serde_json 不转义。
        // 走真实配置字段（dump_text 会按官方结构体丢未知键）。
        let mk = |tag: &str| {
            dump_text(
                &json!({"inbounds": [{
                    "protocol": "socks", "port": 10800, "settings": {}, "tag": tag
                }]}),
                None,
            )
        };
        let out = mk("a\u{2028}b\u{2029}c");
        assert!(out.contains("a\\u2028b\\u2029c"), "{out}");
        // 其它字符原样（HTML 字符不转义、DEL 不转义、控制字符照旧）。
        let out = mk("a<b>&c\u{7f}d");
        assert!(out.contains("a<b>&c\u{7f}d"), "{out}");
    }
}

#[cfg(test)]
mod mergeconf_gap_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn filter_top_keeps_empty_arrays_drops_null_and_unknown() {
        // 非对象输入（数组/标量）返回空 Map。
        assert!(filter_top(&json!([1, 2])).is_empty());
        assert!(filter_top(&Value::String("x".to_string())).is_empty());

        let v = json!({
            "inbounds": [],
            "outbounds": null,
            "log": null,
            "unknown": 1,
            "dns": {"servers": ["1.1.1.1"]}
        });
        let m = filter_top(&v);
        // 空数组是合法 slice，保留；null 是 Go nil，丢弃；未识别键丢弃。
        assert_eq!(m.get("inbounds"), Some(&json!([])));
        assert!(m.get("outbounds").is_none());
        assert!(m.get("log").is_none());
        assert!(m.get("unknown").is_none());
        assert_eq!(m.get("dns"), Some(&json!({"servers": ["1.1.1.1"]})));
    }

    #[test]
    fn merge_tagged_matches_missing_tag_as_empty_and_preserves_prepend_order() {
        // 缺 tag 的项按空串匹配，原位替换（不会被当成新项追加）。
        let mut acc = Map::new();
        acc.insert(
            "outbounds".to_string(),
            json!([{"protocol": "freedom"}, {"tag": "x", "protocol": "blackhole"}]),
        );
        let o = Map::from_iter([(
            "outbounds".to_string(),
            json!([{"protocol": "vmess"}, {"tag": "x", "protocol": "ss"}]),
        )]);
        let mut logs = Vec::new();
        merge_tagged(&mut acc, &o, "outbounds", true, "b.json", &mut logs);
        let list = acc["outbounds"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["protocol"], "vmess");
        assert_eq!(list[1]["protocol"], "ss");
        assert!(logs.iter().all(|l| l.contains("updated outbound")));

        // 多个未命中新项整体前插，且保持它们在后者文件中的相对顺序。
        let mut acc2 = Map::new();
        acc2.insert("outbounds".to_string(), json!([{"tag": "base"}]));
        let o2 = Map::from_iter([(
            "outbounds".to_string(),
            json!([{"tag": "n1"}, {"tag": "n2"}]),
        )]);
        let mut logs2 = Vec::new();
        merge_tagged(&mut acc2, &o2, "outbounds", true, "b.json", &mut logs2);
        let tags: Vec<&str> = acc2["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(tag_of)
            .collect();
        assert_eq!(tags, ["n1", "n2", "base"]);
        assert_eq!(logs2.len(), 2);
        assert!(logs2[0].contains("prepend outbound with tag: n1"));
        assert!(logs2[1].contains("prepend outbound with tag: n2"));
    }

    #[test]
    fn override_into_creates_env_slot_and_ignores_non_object_env() {
        // 基底无 env 时，后者的对象 env 新建槽位并合并；单值 section 整体替换。
        let mut acc = Map::new();
        let o = Map::from_iter([
            ("env".to_string(), json!({"A": "1"})),
            ("log".to_string(), json!({"loglevel": "debug"})),
        ]);
        let mut logs = Vec::new();
        override_into(&mut acc, &o, "b.json", &mut logs);
        assert_eq!(acc["env"]["A"], "1");
        assert_eq!(acc["log"]["loglevel"], "debug");

        // env 不是对象（标量/数组）时忽略，不创建槽位。
        let mut acc2 = Map::new();
        let o2 = Map::from_iter([("env".to_string(), json!("not-an-object"))]);
        override_into(&mut acc2, &o2, "b.json", &mut logs);
        assert!(acc2.get("env").is_none());
    }

    #[test]
    fn sort_for_dump_keeps_legacy_mux_raw() {
        // `mux` 是 `OutboundDetourConfig.LegacyMux`（`json.RawMessage`）：dump 原样回显，
        // 于是 `enabled` 不会因为字母序被挪到 `concurrency` 之后。
        let v = json!({"outbounds": [{"mux": {"enabled": true, "concurrency": 8}, "protocol": "vless"}]});
        let sorted = sort_for_dump(&v, false);
        let keys: Vec<&str> = sorted["outbounds"][0]["mux"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["enabled", "concurrency"]);

        // `settings.multiplex` 在 raw 的 `settings` 子树里，本来就不排序。
        let v = json!({"outbounds": [{"settings": {"multiplex": {"enabled": true, "concurrency": 8}}}]});
        let sorted = sort_for_dump(&v, false);
        let keys: Vec<&str> = sorted["outbounds"][0]["settings"]["multiplex"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["enabled", "concurrency"]);
    }

    #[test]
    fn sort_for_dump_keeps_transport_raw_and_raw_flag_untouched() {
        let v = json!({"transport": {"z": 1, "a": 2}, "log": {"z": 1, "a": 2}});
        let sorted = sort_for_dump(&v, false);
        // 普通对象层键排序：log 内部 a,z；transport 是 RawMessage 子树，保序 z,a。
        let log_keys: Vec<&str> = sorted["log"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(log_keys, ["a", "z"]);
        let transport_keys: Vec<&str> = sorted["transport"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(transport_keys, ["z", "a"]);

        // raw=true 时整棵子树原样返回，不做任何排序。
        let raw = json!({"z": 1, "a": 2, "m": {"y": 1, "b": 2}});
        let kept = sort_for_dump(&raw, true);
        let keys: Vec<&str> = kept
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["z", "a", "m"]);
    }

    #[test]
    fn normalize_log_prefers_camel_key_and_skips_empty_fields() {
        // logLevel 优先于 loglevel；空 access/error/maskAddress 跳过；dnsLog=false 也输出。
        let v = json!({
            "loglevel": "warning",
            "logLevel": "info",
            "access": "",
            "error": "",
            "maskAddress": "",
            "dnsLog": false
        });
        let out = normalize_log(&v);
        let keys: Vec<&str> = out
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["dnsLog", "logLevel"]);
        assert_eq!(out["dnsLog"], Value::Bool(false));
        assert_eq!(out["logLevel"], "info");

        // 非字符串 logLevel 被忽略；dnsLog 缺省补 false；非空 maskAddress 保留。
        let v2 = json!({"logLevel": 123, "maskAddress": "1.2.3.4"});
        let out2 = normalize_log(&v2);
        assert!(out2.get("logLevel").is_none());
        assert_eq!(out2["dnsLog"], Value::Bool(false));
        assert_eq!(out2["maskAddress"], "1.2.3.4");
    }

    #[test]
    fn decode_error_text_and_empty_merge_list() {
        assert_eq!(
            decode_error("a.json", "json", "bad"),
            "infra/conf/serial: failed to decode config: &{Name:a.json Format:json} > bad"
        );
        let (v, logs) = merge_configs_logged(&[]);
        assert_eq!(v, json!({}));
        assert!(logs.is_empty());
        assert_eq!(merge_configs(&[]), json!({}));
    }
}

#[cfg(test)]
mod mergeconf_load_tests {
    use super::*;
    use serde_json::json;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("rxray_mc_{}_{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn put(dir: &std::path::Path, name: &str, body: &str) -> String {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().to_string()
    }

    #[test]
    fn missing_file_reports_open_error() {
        let dir = tmpdir("missing");
        let p = dir.join("nope.json").to_string_lossy().to_string();
        let err = load_merged_by_ext(std::slice::from_ref(&p)).unwrap_err();
        assert_eq!(
            err,
            format!(
                "infra/conf/serial: failed to read config: &{{Name:{p} Format:json}} > open {p}: no such file or directory"
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_extension_has_empty_format() {
        // `format_of` 对不认识的扩展名返回空串，错误链里的 `Format:` 也就为空。
        let dir = tmpdir("ext");
        let p = dir.join("conf.cfg").to_string_lossy().to_string();
        let err = load_merged_by_ext(std::slice::from_ref(&p)).unwrap_err();
        assert!(
            err.starts_with(&format!(
                "infra/conf/serial: failed to read config: &{{Name:{p} Format:}}"
            )),
            "unexpected: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_file_reports_eof() {
        if crate::configfmt::strict_json_enabled() {
            return;
        }
        let dir = tmpdir("empty");
        let p = put(&dir, "empty.json", "");
        let err = load_merged_by_ext(std::slice::from_ref(&p)).unwrap_err();
        assert_eq!(
            err,
            format!(
                "infra/conf/serial: failed to decode config: &{{Name:{p} Format:json}} > infra/conf/serial: failed to read config file > EOF"
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn comment_only_file_is_eof() {
        let dir = tmpdir("comment");
        let p = put(&dir, "c.json", "// 只有注释\n/* 块注释 */\n");
        let err = load_merged_by_ext(&[p]).unwrap_err();
        assert!(
            err.ends_with("failed to read config file > EOF"),
            "unexpected: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_json_reports_decode_error() {
        let dir = tmpdir("badjson");
        let p = put(&dir, "bad.json", "{\"log\": }");
        let err = load_merged_by_ext(std::slice::from_ref(&p)).unwrap_err();
        assert!(err.starts_with(&format!(
            "infra/conf/serial: failed to decode config: &{{Name:{p} Format:json}} > "
        )));
        assert!(
            err.contains("failed to read config file > "),
            "unexpected: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_files_merge_with_logs() {
        let dir = tmpdir("merge");
        let a = put(
            &dir,
            "a.json",
            r#"{"inbounds":[{"tag":"in1","port":1000}],"outbounds":[{"tag":"o1"}]}"#,
        );
        let b = put(
            &dir,
            "b.json",
            r#"{"inbounds":[{"tag":"in1","port":2000}],"outbounds":[{"tag":"o2"}]}"#,
        );
        let (v, logs) = load_merged_logged(&[a.clone(), b.clone()], false).unwrap();
        // 同 tag 的 inbound 原位替换；新 tag 的 outbound 前置。
        assert_eq!(v["inbounds"], json!([{"tag": "in1", "port": 2000}]));
        assert_eq!(v["outbounds"], json!([{"tag": "o2"}, {"tag": "o1"}]));
        assert_eq!(logs.len(), 2);
        assert!(
            logs[0].ends_with("a.json] updated inbound with tag: in1")
                || logs[0].contains("updated inbound with tag: in1"),
            "unexpected: {logs:?}"
        );
        assert!(
            logs.iter()
                .any(|l| l.contains("prepend outbound with tag: o2")),
            "unexpected: {logs:?}"
        );
        // 只要结果时日志被丢弃，内容一致。
        assert_eq!(load_merged_by_ext(&[a, b]).unwrap().0, v);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn toml_file_is_loaded() {
        let dir = tmpdir("toml");
        let p = put(&dir, "c.toml", "[log]\nloglevel = \"warning\"\n");
        let (v, rules) = load_merged_by_ext(&[p]).unwrap();
        assert_eq!(v, json!({"log": {"loglevel": "warning"}}));
        assert!(rules.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
