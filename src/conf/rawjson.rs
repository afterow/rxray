//! 少数配置字段在官方是 `json.RawMessage`：`convert pb` 把它们写进 ProtoBuf 时用的是
//! **源文件里的原始字节**（缩进、换行、空格全保留），而不是重新序列化的紧凑 JSON。
//!
//! - xhttp `h2Params`（`infra/conf/transport_method.go`：`H2Params json.RawMessage`）
//! - xdrive `template`（同文件：`Template json.RawMessage`，`string(c.Template)` 直传）
//!
//! serde 解析成 `Value` 之后原文就丢了，所以加载期按「紧凑序列化 → 原文」建一张表，
//! 构建 pb 时用紧凑文本回查。同一份紧凑文本对应多种缩进时（多文件合并）以后出现的为准，
//! 与官方「后文件覆盖前文件」的合并语义一致。

use std::collections::HashMap;
use std::sync::Mutex;
#[cfg(not(test))]
use std::sync::OnceLock;

/// 需要保留源文件原文的字段名（比较时忽略大小写，与 Go 的字段匹配一致）。
pub const RAW_MESSAGE_KEYS: [&str; 2] = ["h2Params", "template"];

/// 表在进程内只有一张（生产语义：后加载的配置覆盖先加载的）。
#[cfg(not(test))]
fn with_table<R>(f: impl FnOnce(&mut HashMap<String, String>) -> R) -> Option<R> {
    static TABLE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let table = TABLE.get_or_init(|| Mutex::new(HashMap::new()));
    table.lock().ok().map(|mut guard| f(&mut guard))
}

/// 单测里每个线程一张表：`cargo test` 并行跑，配置加载类用例会顺带往全局表里登记原文，
/// 全局单表会让这些断言互相看见对方的条目（CI 上就是这么挂的）。生产代码不受影响。
#[cfg(test)]
fn with_table<R>(f: impl FnOnce(&mut HashMap<String, String>) -> R) -> Option<R> {
    thread_local! {
        static TABLE: Mutex<HashMap<String, String>> = Mutex::new(HashMap::new());
    }
    TABLE.with(|t| t.lock().ok().map(|mut guard| f(&mut guard)))
}

/// 构建 pb 时回查：`compact` 是 `serde_json::to_string` 的结果，命中则返回源文件原文。
pub fn lookup(compact: &str) -> Option<String> {
    with_table(|t| t.get(compact).cloned()).flatten()
}

/// 加载期登记单个字段的原文（原文解析失败就跳过，真正的报错留给解码链）。
pub fn record(raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return;
    };
    let Ok(compact) = serde_json::to_string(&value) else {
        return;
    };
    if compact == trimmed {
        return; // 原文已是紧凑形态，无需登记
    }
    with_table(|t| {
        t.insert(compact, trimmed.to_string());
    });
}

/// 清空登记表。只有单测用得到（并行跑的单测会互相污染全局表）。
#[cfg(test)]
pub fn clear() {
    with_table(|t| t.clear());
}

/// 从一份配置源文本里收集所有 RawMessage 字段的原文。
pub fn record_from_source(raw: &str) {
    // 绝大多数配置里没有这两个键，先做子串预检，省掉一次完整 AST 解析。
    if !RAW_MESSAGE_KEYS
        .iter()
        .any(|k| raw.to_ascii_lowercase().contains(&k.to_ascii_lowercase()))
    {
        return;
    }
    for text in crate::conf::jsonspan::raw_message_values(raw, &RAW_MESSAGE_KEYS) {
        record(&text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每个用例先清掉本线程的表，断言只看自己登记的条目。
    fn fresh() {
        clear();
    }

    #[test]
    fn record_skips_compact_text() {
        fresh();
        // 紧凑原文不登记，避免表里堆积同义项。
        record(r#"{"a":1}"#);
        assert!(lookup(r#"{"a":1}"#).is_none());
    }

    #[test]
    fn record_keeps_indented_source() {
        fresh();
        record("{\n  \"maxConcurrentStreams\": 7\n}");
        // 原文一个字节都不改：`trim()` 只去整串两端的空白，`\n}` 属于内容。
        assert_eq!(
            lookup(r#"{"maxConcurrentStreams":7}"#).as_deref(),
            Some("{\n  \"maxConcurrentStreams\": 7\n}")
        );
    }

    #[test]
    fn record_ignores_scalars_and_broken_json() {
        fresh();
        record("7");
        record("{oops");
        assert!(lookup("7").is_none());
        assert!(lookup("{oops").is_none());
    }

    #[test]
    fn record_from_source_finds_nested_h2params() {
        fresh();
        let src = r#"{
  "xhttpSettings": {
    "h2Params": {
      "maxConcurrentStreams": 9
    },
    "downloadSettings": {
      "xhttpSettings": {
        "h2Params": {"maxConcurrentStreams": 3}
      }
    }
  }
}"#;
        record_from_source(src);
        assert_eq!(
            lookup(r#"{"maxConcurrentStreams":9}"#).as_deref(),
            Some("{\n      \"maxConcurrentStreams\": 9\n    }")
        );
        // 单行源里带空格，就不是「紧凑文本」，照样按原文登记（官方写 pb 用的就是这几个字节）。
        assert_eq!(
            lookup(r#"{"maxConcurrentStreams":3}"#).as_deref(),
            Some(r#"{"maxConcurrentStreams": 3}"#)
        );
    }
}
