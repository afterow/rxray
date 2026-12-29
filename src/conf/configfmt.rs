//! 配置文件格式支持：JSONC 注释剥离、YAML → JSON、TOML → JSON，以及多文件 Override 语义。
//! 对应官方 `core.GetFormat` / `infra/conf/serial/{loader,builder}.go` / `infra/conf/json/reader.go`。

use serde_json::{Map, Value};

use crate::pbjson::{format_of, read_input};

// ---------------------------------------------------------------- JSONC

#[derive(Clone, Copy, PartialEq)]
enum JsonState {
    Content,
    Escape,
    DoubleQuote,
    DoubleQuoteEscape,
    SingleQuote,
    SingleQuoteEscape,
    Comment,
    Slash,
    MultilineComment,
    MultilineCommentStar,
}

/// 复刻 `infra/conf/json.Reader`：剥离 Java/Python 风格注释，保留字符串内容。
pub fn strip_json_comments(raw: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut state = JsonState::Content;
    for &x in raw {
        match state {
            JsonState::Content => match x {
                b'"' => {
                    state = JsonState::DoubleQuote;
                    out.push(x);
                }
                b'\'' => {
                    state = JsonState::SingleQuote;
                    out.push(x);
                }
                b'\\' => state = JsonState::Escape,
                b'#' => state = JsonState::Comment,
                b'/' => state = JsonState::Slash,
                _ => out.push(x),
            },
            JsonState::Escape => {
                out.push(b'\\');
                out.push(x);
                state = JsonState::Content;
            }
            JsonState::DoubleQuote => match x {
                b'"' => {
                    state = JsonState::Content;
                    out.push(x);
                }
                b'\\' => state = JsonState::DoubleQuoteEscape,
                _ => out.push(x),
            },
            JsonState::DoubleQuoteEscape => {
                out.push(b'\\');
                out.push(x);
                state = JsonState::DoubleQuote;
            }
            JsonState::SingleQuote => match x {
                b'\'' => {
                    state = JsonState::Content;
                    out.push(x);
                }
                b'\\' => state = JsonState::SingleQuoteEscape,
                _ => out.push(x),
            },
            JsonState::SingleQuoteEscape => {
                out.push(b'\\');
                out.push(x);
                state = JsonState::SingleQuote;
            }
            JsonState::Comment => {
                if x == b'\n' {
                    state = JsonState::Content;
                    out.push(x);
                }
            }
            JsonState::Slash => match x {
                b'/' => state = JsonState::Comment,
                b'*' => state = JsonState::MultilineComment,
                _ => {
                    out.push(b'/');
                    out.push(x);
                    state = JsonState::Content;
                }
            },
            JsonState::MultilineComment => match x {
                b'*' => state = JsonState::MultilineCommentStar,
                b'\n' => out.push(x),
                _ => {}
            },
            JsonState::MultilineCommentStar => match x {
                b'/' => state = JsonState::Content,
                b'*' => {}
                b'\n' => out.push(x),
                _ => state = JsonState::MultilineComment,
            },
        }
    }
    out
}

// ---------------------------------------------------------------- YAML

#[derive(Clone)]
struct YLine {
    indent: usize,
    text: String,
    /// 1-based 源文件行号（批次 471：官方 go-yaml 诊断只回 `line N`，需要透传定位）。
    line: usize,
}

/// 剥离行尾注释（引号内的 `#` 保留；`#` 必须位于行首或空白之后）。
fn strip_yaml_comment(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut st = 0u8; // 0 普通、1 双引号、2 单引号
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match st {
            0 => {
                if c == '#' {
                    let prev_ws = out.is_empty() || out.ends_with(' ') || out.ends_with('\t');
                    if prev_ws {
                        break;
                    }
                    out.push(c);
                } else if c == '"' {
                    st = 1;
                    out.push(c);
                } else if c == '\'' {
                    st = 2;
                    out.push(c);
                } else {
                    out.push(c);
                }
            }
            1 => {
                out.push(c);
                if c == '\\' {
                    if i + 1 < chars.len() {
                        out.push(chars[i + 1]);
                        i += 1;
                    }
                } else if c == '"' {
                    st = 0;
                }
            }
            _ => {
                out.push(c);
                if c == '\'' {
                    st = 0;
                }
            }
        }
        i += 1;
    }
    out.trim_end().to_string()
}

fn yaml_lines(text: &str) -> Result<Vec<YLine>, String> {
    let mut out = Vec::new();
    // 上一个有效行是否是「内联标量的键值行」（`a: 1`）。go-yaml 对缩进位置上的 tab 分两档：
    // 前面已有内联标量 → `found a tab character that violates indentation`；
    // 否则 → `found character that cannot start any token`（且 tab 落在源文件第 1 行时不带行号）。
    let mut prev_inline = false;
    // `...` 是文档结束符：go-yaml 的 Unmarshal 只读第一个文档，之后的字节全部忽略。
    // 但「隐式文档（没有 `---`）为空就遇到 `...`」会报 `did not find expected node content`。
    let mut seen_doc_start = false;
    let mut seen_content = false;
    let mut first_nonblank: Option<usize> = None;
    // `%TAG` 指令声明的 tag handle（`!e!` → `tag:example.com,2000:app/`），按出现顺序查找。
    let mut tag_handles: Vec<(String, String)> = Vec::new();
    // 当前是否处于块标量（`|`/`>`）内容区间，值为块头所在行的缩进。
    let mut block_bi: Option<usize> = None;
    // 批次 471：保留 1-based 源行号，供 `yaml: line N:` 诊断回显（官方 go-yaml 只有行号、无列号）。
    // 跨行的引号标量（`- 'a\n\n  b'`，pyyaml 对多行字符串的默认写法）先按 flow scalar
    // 折叠规则拼成一条逻辑行，否则会被当未闭合引号报 `unexpected end of stream`。
    // flow mapping 两项之间少了逗号：折叠成一行后换行信息已丢失，必须先按原始行判。
    if let Some(e) = flow_mapping_missing_comma_error(text) {
        return Err(e);
    }
    for (line_no, raw, folded) in fold_flow_collections(fold_quoted_scalars(text)) {
        let in_block = block_bi.is_some();
        // 块标量内容里 `#` 是字面内容、空行是内容的一部分，都不能按 YAML 注释剥掉。
        let stripped = if folded || in_block {
            raw.clone()
        } else {
            strip_yaml_comment(&raw)
        };
        let t = stripped.trim_end();
        // 首个「非空白行」（含注释与指令）的源行号，供空隐式文档的 node content 诊断。
        if first_nonblank.is_none() && !raw.trim().is_empty() {
            first_nonblank = Some(line_no);
        }
        // 块标量内容行里的 tab：官方给的是另一句文案（缩进里期望空格）。
        if block_bi.is_some() && raw.trim_start_matches(' ').starts_with('\t') {
            return Err(format!(
                "yaml: line {line_no}: found a tab character where an indentation space is expected"
            ));
        }
        // tab 出现在行首（缩进位置）：不论该行是否还有其他内容，官方都直接报错。
        if raw.starts_with('\t') {
            if prev_inline {
                return Err(format!(
                    "yaml: line {line_no}: found a tab character that violates indentation"
                ));
            }
            if line_no == 1 {
                return Err("yaml: found character that cannot start any token".to_string());
            }
            return Err(format!(
                "yaml: line {line_no}: found character that cannot start any token"
            ));
        }
        // 块标量区间结束：遇到缩进不深于块头的非空行。
        if block_bi.is_some() && !raw.trim().is_empty() {
            let lead = raw.chars().take_while(|c| *c == ' ').count();
            if lead <= block_bi.unwrap_or(0) {
                block_bi = None;
            }
        }
        if t.trim().is_empty() {
            if in_block {
                // 块标量里的空行是内容（`|+` 要保留、`|` 中间空行要保留），带着行号入列。
                out.push(YLine {
                    indent: block_bi.unwrap_or(0) + 1,
                    text: String::new(),
                    line: line_no,
                });
            }
            continue;
        }
        let pre = t.trim_start();
        if let Some(rest) = pre.strip_prefix("%YAML") {
            // go-yaml（v3）只接受 1.1 版本的指令，`%YAML 1.2` 直接报 incompatible。
            if rest.trim() != "1.1" {
                return Err("yaml: found incompatible YAML document".to_string());
            }
            continue;
        }
        if let Some(rest) = pre.strip_prefix("%TAG") {
            // `%TAG !e! tag:example.com,2000:app/` 定义 tag handle，后续 `!e!foo` 展开成
            // `tag:example.com,2000:app/foo`（官方 go-yaml 同语义）。
            let mut it = rest.split_whitespace();
            if let (Some(h), Some(prefix)) = (it.next(), it.next()) {
                tag_handles.push((h.to_string(), prefix.to_string()));
            }
            continue;
        }
        if pre.starts_with('%') {
            continue;
        }
        // 把 `!handle!suffix` 重写成 verbatim 或短名形式，交给 split_tag_prefix 统一处理。
        let rewritten = if in_block || folded {
            t.to_string()
        } else {
            match rewrite_tag_handles(t, &tag_handles) {
                Ok(v) => v,
                // 官方把行号报在 tag 所在行的上一行；首行时省略行号。
                Err(()) => {
                    return Err(if line_no > 1 {
                        format!("yaml: line {}: found undefined tag handle", line_no - 1)
                    } else {
                        "yaml: found undefined tag handle".to_string()
                    })
                }
            }
        };
        let t = rewritten.trim_end();
        let trimmed = t.trim_start();
        if trimmed == "---" {
            // 多文档：go-yaml 的 Unmarshal 只取第一个文档，第二个 `---` 起全部忽略。
            if seen_content {
                break;
            }
            seen_doc_start = true;
            continue;
        }
        if trimmed == "..." {
            if !seen_doc_start && !seen_content {
                // 显式 `---` 之前才有隐式文档；隐式空文档遇到结束符就是 node content 错。
                return Err(match first_nonblank {
                    Some(l) if l != line_no => {
                        format!("yaml: line {l}: did not find expected node content")
                    }
                    _ => "yaml: did not find expected node content".to_string(),
                });
            }
            break;
        }
        let indent = t.chars().count() - trimmed.chars().count();
        seen_content = true;
        prev_inline = match split_key_colon(trimmed) {
            Some((_, rest)) => !rest.is_empty(),
            None => false,
        };
        // 记录块标量头，供后续行判断是否落在块内容里。
        if block_head_rest(trimmed) {
            block_bi = Some(indent);
        }
        out.push(YLine {
            indent,
            text: trimmed.to_string(),
            line: line_no,
        });
    }
    Ok(out)
}

/// 把行内 `!handle!suffix` 形式的 tag 按 `%TAG` 声明展开：yaml.org 前缀落成 `!!suffix`
/// （交给既有短名表），其它前缀落成 `!<uri>`（verbatim），本地 `!` 前缀保持原样。
fn rewrite_tag_handles(line: &str, handles: &[(String, String)]) -> Result<String, ()> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            out.push(c);
            if q == '"' && c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            out.push(c);
            i += 1;
            continue;
        }
        let starts_tag = c == '!'
            && (i == 0
                || chars[i - 1].is_whitespace()
                || matches!(chars[i - 1], '[' | '{' | ',' | '?'));
        if starts_tag {
            if let Some((end, handle, suffix)) = parse_tag_token(&chars, i) {
                let prefix = handles
                    .iter()
                    .rev()
                    .find(|(h, _)| *h == handle)
                    .map(|(_, p)| p.clone())
                    .unwrap_or_else(|| {
                        if handle == "!!" {
                            "tag:yaml.org,2002:".to_string()
                        } else {
                            "!".to_string()
                        }
                    });
                if handle != "!" && handle != "!!" && !handles.iter().any(|(h, _)| *h == handle) {
                    // 未声明的 `!h!` handle：go-yaml 直接报 undefined tag handle。
                    return Err(());
                }
                // 自定义前缀一律落成本地 tag（后续按未知 tag 字符串化），
                // 避免 `!<uri>` 里的 `,`/`}` 破坏 flow 集合切分。
                if prefix == "tag:yaml.org,2002:" {
                    out.push_str("!!");
                    out.push_str(&suffix);
                } else {
                    out.push('!');
                    out.push_str(&suffix);
                }
                i = end;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    Ok(out)
}

/// 从 `!` 位置解析 tag token，返回 (结束下标, handle, suffix)；verbatim `!<...>` 返回 None。
fn parse_tag_token(chars: &[char], i: usize) -> Option<(usize, String, String)> {
    if chars.get(i + 1) == Some(&'<') {
        return None;
    }
    let mut j = i + 1;
    let handle;
    if chars.get(j) == Some(&'!') {
        handle = "!!".to_string();
        j += 1;
    } else {
        let mut k = j;
        while k < chars.len() && is_tag_name_char(chars[k]) {
            k += 1;
        }
        if chars.get(k) == Some(&'!') {
            handle = chars[i..=k].iter().collect();
            j = k + 1;
        } else {
            handle = "!".to_string();
        }
    }
    let mut end = j;
    while end < chars.len() && is_tag_name_char(chars[end]) {
        end += 1;
    }
    if end == j {
        return None;
    }
    Some((end, handle, chars[j..end].iter().collect()))
}

fn is_tag_name_char(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(
            c,
            '-' | '_'
                | '.'
                | '~'
                | '/'
                | '='
                | '+'
                | '%'
                | '@'
                | '&'
                | '$'
                | '*'
                | '\''
                | '('
                | ')'
                | ';'
                | '?'
                | ':'
        )
}

/// 行内是否停在未闭合的引号里（返回引号字符）。引号外的 `#` 起注释，扫描到此为止。
fn unclosed_quote(line: &str) -> Option<char> {
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut cur: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        match cur {
            Some(q) => {
                if q == b'"' && c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    if q == b'\'' && b.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    cur = None;
                }
                i += 1;
            }
            None => {
                if c == b'#' && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') {
                    break;
                }
                if c == b'"' || c == b'\'' {
                    cur = Some(c);
                }
                i += 1;
            }
        }
    }
    cur.map(|q| q as char)
}

/// 把跨行引号标量折叠成一行：单个换行折成空格，k 个空行折成 k 个换行（YAML flow scalar）。
/// 扫到文件末尾仍未闭合时原样返回该行，交给上层保持 `unexpected end of stream` 诊断。
/// 续行是否是「新的 flow mapping 键」（`k:` / `k :` / `k: v` / `k:}`）。
/// 值折行的续行（`world}`）没有顶层冒号，不算新键。
fn is_flow_key_line(t: &str) -> bool {
    let b = t.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if q == b'"' && c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            b':' if depth == 0 => {
                return match b.get(i + 1).copied() {
                    None => true,
                    Some(n) => matches!(n, b' ' | b'\t' | b'}' | b',' | b'\n' | b'\r'),
                };
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// flow mapping 两项之间少了逗号：`a: {b: 1` 换行接 `c: 2}` 官方报
/// `did not find expected ',' or '}'`，行号指向缺逗号处的键值行。
/// 值折行（`{b: hello\n  world}`）与嵌套 flow sequence 折行（`{a: [1\n2]}`）都合法，
/// 故只在「上一行不以逗号收尾、且续行出现新的 key」时判真。
fn flow_mapping_missing_comma_error(text: &str) -> Option<String> {
    let lines: Vec<(usize, String)> = text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, strip_yaml_comment(l).trim_end().to_string()))
        .collect();
    let mut i = 0usize;
    while i < lines.len() {
        let head = &lines[i].1;
        if !flow_value_head(head) {
            i += 1;
            continue;
        }
        let mut acc = head.clone();
        if flow_depth(&acc) == 0 {
            i += 1;
            continue;
        }
        let mapping = head
            .find(['[', '{'])
            .map(|p| head.as_bytes()[p] == b'{')
            .unwrap_or(false);
        let mut prev = i;
        i += 1;
        while i < lines.len() {
            let t = lines[i].1.trim();
            if !t.is_empty() {
                // 上一行以 `{`/`[` 或逗号收尾时，续行自然是新的一项（`log: {\n  x: 1\n}`）。
                let head_end = acc.trim_end();
                let prev_ends_sep =
                    head_end.ends_with(',') || head_end.ends_with('{') || head_end.ends_with('[');
                if mapping && !prev_ends_sep && is_flow_key_line(t) {
                    return Some(format!(
                        "yaml: line {}: did not find expected ',' or '}}'",
                        lines[prev].0
                    ));
                }
                prev = i;
                acc.push(' ');
                acc.push_str(t);
            }
            if flow_depth(&acc) == 0 {
                break;
            }
            i += 1;
        }
        i += 1;
    }
    None
}

/// 值以 `[`/`{` 开头时，把跨行的 flow 集合拼成一条逻辑行（官方 go-yaml 支持
/// `log: {\n  loglevel: warning\n}` 这种写法）。
fn fold_flow_collections(lines: Vec<(usize, String, bool)>) -> Vec<(usize, String, bool)> {
    let mut out: Vec<(usize, String, bool)> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let (mut no, mut cur) = (lines[i].0, lines[i].1.clone());
        i += 1;
        if flow_value_head(&cur) && flow_depth(&cur) > 0 {
            // flow context 里 `#` 起头到行尾都是注释（官方 `a: [1, # c` + 下一行 `2]`）。
            cur = strip_flow_comment(&cur);
            let mut depth = flow_depth(&cur);
            let mut last = no;
            while i < lines.len() && depth > 0 {
                last = lines[i].0;
                let add = strip_flow_comment(lines[i].1.trim());
                if !add.is_empty() {
                    cur.push(' ');
                    cur.push_str(&add);
                }
                depth = flow_depth(&cur);
                i += 1;
            }
            // 拼到文件尾仍未闭合：官方把行号报在最后消耗的那一行上。
            if depth > 0 {
                no = last;
            }
        }
        out.push((no, cur, false));
    }
    out
}

/// 剥掉引号外的行尾注释：`#` 位于行首或前一个字符是空白时才算注释起始。
fn strip_flow_comment(s: &str) -> String {
    let b = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        match quote {
            Some(q) => {
                if q == b'"' && c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                b'"' | b'\'' => quote = Some(c),
                b'#' if i == 0 || (b[i - 1] as char).is_whitespace() => {
                    return s[..i].trim_end().to_string();
                }
                _ => {}
            },
        }
        i += 1;
    }
    s.to_string()
}

/// 该行的值是否以 `[`/`{` 起头（flow 集合）。
fn flow_value_head(line: &str) -> bool {
    let t = line.trim_start();
    let v = match t.strip_prefix("- ") {
        Some(r) => r.trim_start(),
        None => match split_key_colon(t) {
            Some((_, r)) => r.trim_start(),
            None => return false,
        },
    };
    v.starts_with('[') || v.starts_with('{')
}

/// 引号外的 `[`/`{` 未闭合深度。
fn flow_depth(s: &str) -> usize {
    let b = s.as_bytes();
    let mut depth: i64 = 0;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        match quote {
            Some(q) => {
                if q == b'"' && c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                b'"' | b'\'' => quote = Some(c),
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth -= 1,
                b'#' => break,
                _ => {}
            },
        }
        i += 1;
    }
    depth.max(0) as usize
}

fn fold_quoted_scalars(text: &str) -> Vec<(usize, String, bool)> {
    let raws: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raws.len() {
        let raw = raws[i];
        let Some(q) = unclosed_quote(raw) else {
            out.push((i + 1, raw.to_string(), false));
            i += 1;
            continue;
        };
        let mut buf = raw.trim_end().to_string();
        let mut j = i + 1;
        let mut blank = 0usize;
        let mut closed = false;
        while j < raws.len() {
            let s = raws[j];
            if s.trim().is_empty() {
                blank += 1;
                j += 1;
                continue;
            }
            if blank == 0 {
                buf.push(' ');
            } else {
                for _ in 0..blank {
                    buf.push('\n');
                }
            }
            blank = 0;
            buf.push_str(s.trim());
            if unclosed_quote(&buf).is_none() {
                closed = true;
                j += 1;
                break;
            }
            j += 1;
        }
        if closed {
            out.push((i + 1, buf, true));
            i = j;
        } else {
            out.push((i + 1, raw.to_string(), false));
            i += 1;
        }
        let _ = q;
    }
    out
}

/// go-yaml scanner 对双引号转义与 `!!` 空 tag 的诊断（实测 26.11.9）：
/// - 未知转义 → `found unknown escape character`（**不带**具体字符）
/// - `\x`/`\u`/`\U` 之后位数不足或不是十六进制 → `did not find expected hexdecimal number`
/// - `!!` 后没有后缀名 → `did not find expected tag URI`
///
/// 行号口径与 `scanner_error` 一致：第 1 行不带 `line N:`，之后带。
/// 字符串字面量与块标量体里的 `!!`、`\q` 都是普通文本，不参与判定。
fn yaml_scalar_lex_diag(text: &str) -> Option<String> {
    const ESCAPES: &str = "0abtnvfre \"/\\N_LP";
    // 块标量体的缩进列（`|`/`>` 头所在行缩进）；体行不扫描。
    let mut block_indent: Option<usize> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let indent = raw.chars().take_while(|c| *c == ' ').count();
        if let Some(bi) = block_indent {
            if raw.trim().is_empty() || indent > bi {
                continue;
            }
            block_indent = None;
        }
        // 指令行（`%TAG !! tag:...`）里的 `!!` 是 handle 定义，文档标记只是分隔。
        let head = raw.trim();
        if head.starts_with('%') || head == "---" || head == "..." {
            continue;
        }
        let chars: Vec<char> = raw.chars().collect();
        let mut i = 0usize;
        let mut quote: Option<char> = None;
        while i < chars.len() {
            let c = chars[i];
            if quote.is_none() && c == '#' {
                break;
            }
            match quote {
                Some('"') => {
                    if c == '\\' {
                        let Some(&e) = chars.get(i + 1) else { break };
                        if "xuU".contains(e) {
                            let want = match e {
                                'x' => 2,
                                'u' => 4,
                                _ => 8,
                            };
                            let hex: Vec<char> =
                                chars.iter().skip(i + 2).take(want).copied().collect();
                            if hex.len() < want || !hex.iter().all(|h| h.is_ascii_hexdigit()) {
                                return Some(yaml_scanner_diag(
                                    line_no,
                                    "did not find expected hexdecimal number",
                                ));
                            }
                            i += 2 + want;
                            continue;
                        }
                        if !ESCAPES.contains(e) {
                            return Some(yaml_scanner_diag(
                                line_no,
                                "found unknown escape character",
                            ));
                        }
                        i += 2;
                        continue;
                    }
                    if c == '"' {
                        quote = None;
                    }
                    i += 1;
                }
                Some(_) => {
                    if c == '\'' {
                        quote = None;
                    }
                    i += 1;
                }
                None => {
                    if c == '"' || c == '\'' {
                        quote = Some(c);
                        i += 1;
                        continue;
                    }
                    if c == '!' && chars.get(i + 1) == Some(&'!') {
                        match chars.get(i + 2) {
                            None => {
                                return Some(yaml_scanner_diag(
                                    line_no,
                                    "did not find expected tag URI",
                                ))
                            }
                            Some(&n) if n.is_whitespace() || matches!(n, ',' | ']' | '}') => {
                                return Some(yaml_scanner_diag(
                                    line_no,
                                    "did not find expected tag URI",
                                ))
                            }
                            _ => {}
                        }
                        i += 2;
                        continue;
                    }
                    if matches!(c, '|' | '>')
                        && chars[i + 1..]
                            .iter()
                            .all(|x| matches!(x, '+' | '-' | '0'..='9') || x.is_whitespace())
                    {
                        block_indent = Some(indent);
                        break;
                    }
                    i += 1;
                }
            }
        }
    }
    None
}

/// 块序列之后出现、go-yaml 无法并入序列的行（实测 26.11.9）：
/// - 与项同缩进的 mapping key：父 key 比项缩进浅时报 `did not find expected '-' indicator`
///   （行号为冲突行 - 1）；父 key 与项同缩进（`a:` 后直接跟 `- x`）时是合法退出，放过
/// - 标量项之后更深缩进的 mapping key → `mapping values are not allowed in this context`（行号为冲突行）
/// - flow 集合项之后更深缩进的 mapping key → 同 `'-' indicator`
/// - 顶层不缩进的裸标量行 → `could not find expected ':'`（行号为该行 +1）
///
/// 项本身是 mapping（`- a: 1` 后跟 `  b: 2`）、显式 key（`- ? [a]` 后跟 `  : 1`）、
/// 块标量头（`- |` 后跟内容）、锚点/别名/标签起头（`- &ib` 后跟 `    port: 1`）或后续是
/// 嵌套序列项（`- 1` 后跟 `  - 2`）都是合法形态。
fn yaml_block_seq_tail_error(text: &str) -> Option<String> {
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Empty,
        Scalar,
        Flow,
        Mapping,
    }
    fn kind_of(r: &str) -> Kind {
        let r = r.trim();
        if r.is_empty() || r.starts_with(['|', '>']) || r.starts_with(['&', '*', '!']) {
            Kind::Empty
        } else if r.starts_with(['[', '{']) {
            Kind::Flow
        } else if r.starts_with('?') || split_key_colon(r).is_some() {
            Kind::Mapping
        } else {
            Kind::Scalar
        }
    }
    // 块序列栈：(项 `-` 所在缩进, 最后一项的类型, 父 key 是否与项同缩进)。
    let mut stack: Vec<(usize, Kind, bool)> = Vec::new();
    let mut last_key_indent: Option<usize> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = raw.chars().take_while(|c| *c == ' ').count();
        if trimmed == "-" || trimmed.starts_with("- ") {
            let rest = if trimmed == "-" { "" } else { &trimmed[2..] };
            let kind = kind_of(rest);
            stack.retain(|(i, _, _)| *i < indent);
            stack.push((indent, kind, last_key_indent == Some(indent)));
            continue;
        }
        // 缩进不超过当前行的层仍然有效，更深的层已闭合。
        stack.retain(|(i, _, _)| *i <= indent);
        let Some(&(si, kind, parent_same)) = stack.last() else {
            stack.clear();
            if !trimmed.starts_with([':', '?']) && split_key_colon(trimmed).is_some() {
                last_key_indent = Some(indent);
            }
            continue;
        };
        // 值位置又冒出 `key:`；`:`/`?` 起头的是显式 key 的续行。
        let is_key = !trimmed.starts_with([':', '?']) && split_key_colon(trimmed).is_some();
        if indent > si {
            if is_key {
                last_key_indent = Some(indent);
                match kind {
                    Kind::Mapping | Kind::Empty => {}
                    Kind::Flow => {
                        return Some(format!(
                            "yaml: line {}: did not find expected '-' indicator",
                            line_no.saturating_sub(1).max(1)
                        ))
                    }
                    Kind::Scalar => {
                        return Some(format!(
                            "yaml: line {line_no}: mapping values are not allowed in this context"
                        ))
                    }
                }
            }
            continue;
        }
        // 与项同级：序列要么继续是 `-` 项，要么由外层 mapping 的下一个键结束。
        stack.retain(|(i, _, _)| *i < si);
        if is_key {
            last_key_indent = Some(indent);
            if parent_same {
                continue;
            }
            return Some(format!(
                "yaml: line {}: did not find expected '-' indicator",
                line_no.saturating_sub(1).max(1)
            ));
        }
        if si == 0 && !parent_same {
            // 顶层裸标量：go-yaml 当 plain scalar 起头的 simple key，跨到下一行仍无 `:`。
            return Some(format!(
                "yaml: line {}: could not find expected ':'",
                line_no + 1
            ));
        }
    }
    None
}

/// `!!binary` 的值必须能按标准 base64 解码，否则 go-yaml 报
/// `yaml: !!binary value contains invalid base64 data`（不带行号、不影响其余字段）。
fn yaml_binary_tag_error(text: &str) -> Option<String> {
    const MSG: &str = "yaml: !!binary value contains invalid base64 data";
    for raw in text.lines() {
        let Some(pos) = raw.find("!!binary") else {
            continue;
        };
        let rest = &raw[pos + "!!binary".len()..];
        if !rest.starts_with([' ', '\t']) {
            continue;
        }
        let t = rest.trim();
        let inner = if let Some(x) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
            x
        } else if let Some(x) = t.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
            x
        } else {
            t.split_whitespace().next().unwrap_or("")
        };
        let ok = inner.is_empty()
            || (inner.len() % 4 == 0
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
        if !ok {
            return Some(MSG.to_string());
        }
    }
    None
}

/// 批次 471：给不带行号的 `yaml: <body>` 诊断补上当前源行号；已带 `line N` 的不重复添加。
fn with_yaml_line(src_line: usize, err: String) -> String {
    if err.contains("yaml: line ") {
        return err;
    }
    match err.strip_prefix("yaml: ") {
        Some(body) => format!("yaml: line {src_line}: {body}"),
        None => err,
    }
}

fn is_dash_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ") || text.starts_with("-\t")
}

fn split_key_colon(text: &str) -> Option<(&str, &str)> {
    let chars: Vec<char> = text.chars().collect();
    let mut st = 0u8;
    let mut i = 0usize;
    let mut byte_idx = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match st {
            0 => {
                if c == '"' {
                    st = 1;
                } else if c == '\'' {
                    st = 2;
                } else if c == '[' || c == '{' {
                    st = 3;
                } else if c == ':' {
                    let next_ok = chars
                        .get(i + 1)
                        .map(|n| *n == ' ' || *n == '\t')
                        .unwrap_or(true);
                    if next_ok {
                        let before: String = chars[..i].iter().collect();
                        let _after: String = chars[i + 1..].iter().collect();
                        let after_off = text
                            .char_indices()
                            .nth(i + 1)
                            .map(|(b, _)| b)
                            .unwrap_or(text.len());
                        let _ = byte_idx;
                        return Some((&text[..before.len()], text[after_off..].trim_start()));
                    }
                }
            }
            1 => {
                if c == '\\' {
                    i += 1;
                } else if c == '"' {
                    st = 0;
                }
            }
            2 => {
                if c == '\'' {
                    st = 0;
                }
            }
            _ => {
                if c == ']' || c == '}' {
                    st = 0;
                }
            }
        }
        byte_idx += c.len_utf8();
        i += 1;
    }
    None
}

fn parse_yaml_plain(s: &str) -> Value {
    let s = s.trim();
    if s.is_empty() || s == "~" || s == "null" || s == "Null" || s == "NULL" {
        return Value::Null;
    }
    match s {
        "y" | "Y" | "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            return Value::Bool(true)
        }
        "n" | "N" | "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            return Value::Bool(false)
        }
        _ => {}
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if let Ok(v) = i64::from_str_radix(hex, 16) {
            return Value::from(v);
        }
    }
    if let Ok(v) = s.parse::<i64>() {
        return Value::from(v);
    }
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() && !s.contains('_') {
            if f.fract() == 0.0 && f.abs() <= 9.007_199_254_740_992e15 {
                return Value::from(f as i64);
            }
            if let Some(n) = serde_json::Number::from_f64(f) {
                return Value::Number(n);
            }
        }
    }
    Value::String(s.to_string())
}

fn unescape_double(s: &str) -> Result<String, String> {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c != '\\' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        let Some(&e) = chars.get(i) else {
            return Err("yaml: found unknown escape character".to_string());
        };
        match e {
            '0' => out.push('\0'),
            'a' => out.push('\u{7}'),
            'b' => out.push('\u{8}'),
            't' | '\t' => out.push('\t'),
            'n' => out.push('\n'),
            'v' => out.push('\u{b}'),
            'f' => out.push('\u{c}'),
            'r' => out.push('\r'),
            'e' => out.push('\u{1b}'),
            ' ' => out.push(' '),
            '"' => out.push('"'),
            '/' => out.push('/'),
            '\\' => out.push('\\'),
            'N' => out.push('\u{85}'),
            '_' => out.push('\u{a0}'),
            'L' => out.push('\u{2028}'),
            'P' => out.push('\u{2029}'),
            'x' | 'u' | 'U' => {
                let n = match e {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                if i + n >= chars.len() {
                    return Err("yaml: did not find expected hexdecimal number".to_string());
                }
                let hex: String = chars[i + 1..i + 1 + n].iter().collect();
                let v = u32::from_str_radix(&hex, 16)
                    .map_err(|_| "yaml: did not find expected hexdecimal number".to_string())?;
                out.push(char::from_u32(v).unwrap_or('\0'));
                i += n;
            }
            _ => return Err("yaml: found unknown escape character".to_string()),
        }
        i += 1;
    }
    Ok(out)
}

/// go-yaml 在 flow 集合（`[...]` / `{...}`）未闭合时的两种诊断。
///
/// 实测（26.11.9）：解析器在「期望一个节点」的位置撞到行末/EOF 报
/// `did not find expected node content`（`[`、`[1,`、`{`、`[\n`），
/// 在「期望分隔符或闭合符」的位置撞到行末报 `did not find expected ',' or ']'`
/// （`[1`、`{b: 1`）。判据就是某层最后一个完整节点之后是否还停在「等节点」：
/// 空内容或以顶层逗号收尾都仍是 node 状态。
fn flow_eof_error(inner: &str, close: char) -> String {
    let mut depth = 0i32;
    let mut in_quote: Option<char> = None;
    let mut esc = false;
    let mut has_content = false;
    let mut last_is_comma = false;
    for c in inner.chars() {
        if let Some(q) = in_quote {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == q {
                in_quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => {
                in_quote = Some(c);
                has_content = true;
                last_is_comma = false;
            }
            '[' | '{' => {
                depth += 1;
                has_content = true;
                last_is_comma = false;
            }
            ']' | '}' => {
                depth -= 1;
                last_is_comma = false;
            }
            ',' if depth == 0 => last_is_comma = true,
            c if c.is_whitespace() => {}
            _ => {
                has_content = true;
                last_is_comma = false;
            }
        }
    }
    if !has_content || last_is_comma {
        "yaml: did not find expected node content".to_string()
    } else {
        format!("yaml: did not find expected ',' or '{close}'")
    }
}

/// 解析流式集合 `[...]` / `{...}` 或标量。
fn parse_scalar_token(s: &str) -> Result<Value, String> {
    let t = s.trim();
    // flow 集合内的显式 tag（`{k: !!str 5}`、`[!foo bar]`）：与块上下文同一套语义。
    if let (Some(tag), body) = split_tag_prefix(t) {
        return apply_tag(&tag, &body, &YAnchors::default());
    }
    if t.starts_with('[') {
        if !t.trim_end().ends_with(']') {
            let body = t.trim_end();
            return Err(flow_eof_error(&body[1..], ']'));
        }
        let inner = &t.trim_end()[1..t.trim_end().len() - 1];
        let items = split_flow(inner)?;
        let mut arr = Vec::new();
        for it in items {
            if it.trim().is_empty() {
                continue;
            }
            arr.push(parse_scalar_token(&it)?);
        }
        return Ok(Value::Array(arr));
    }
    if t.starts_with('{') {
        if !t.trim_end().ends_with('}') {
            let body = t.trim_end();
            return Err(flow_eof_error(&body[1..], '}'));
        }
        let inner = &t.trim_end()[1..t.trim_end().len() - 1];
        let items = split_flow(inner)?;
        let mut map = Map::new();
        for it in items {
            if it.trim().is_empty() {
                continue;
            }
            let Some((k, v)) = split_key_colon(it.trim()) else {
                return Err("yaml: did not find expected ':'".to_string());
            };
            let key = yaml_key(k)?;
            let val = parse_scalar_token(v)?;
            map.insert(key, val);
        }
        return Ok(Value::Object(map));
    }
    if let Some(rest) = t.strip_prefix('"') {
        let chars: Vec<char> = rest.chars().collect();
        let mut i = 0usize;
        let mut esc = false;
        let mut end: Option<usize> = None;
        while i < chars.len() {
            let c = chars[i];
            if esc {
                esc = false;
                i += 1;
                continue;
            }
            if c == '\\' {
                esc = true;
                i += 1;
                continue;
            }
            if c == '"' {
                end = Some(i);
                break;
            }
            i += 1;
        }
        let Some(end) = end else {
            return Err("yaml: found unexpected end of stream".to_string());
        };
        let body: String = chars[..end].iter().collect();
        let tail: String = chars[end + 1..].iter().collect();
        let mut v = unescape_double(&body)?;
        if !tail.trim().is_empty() {
            // 形如 "abc" extra：go-yaml 会报错，这里宽松当字符串拼接。
            v.push_str(tail.trim());
        }
        return Ok(Value::String(v));
    }
    if let Some(rest) = t.strip_prefix('\'') {
        let mut out = String::new();
        let chars: Vec<char> = rest.chars().collect();
        let mut i = 0usize;
        let mut closed = false;
        while i < chars.len() {
            if chars[i] == '\'' {
                if chars.get(i + 1) == Some(&'\'') {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                closed = true;
                i += 1;
                break;
            }
            out.push(chars[i]);
            i += 1;
        }
        if !closed {
            return Err("yaml: found unexpected end of stream".to_string());
        }
        let tail: String = chars[i..].iter().collect();
        if !tail.trim().is_empty() {
            out.push_str(tail.trim());
        }
        return Ok(Value::String(out));
    }
    if let Some(rest) = t.strip_prefix('&') {
        // 锚点：忽略名字，返回其后内容
        let rest_trim = rest.trim_start();
        if let Some(pos) = rest_trim.find(char::is_whitespace) {
            return parse_scalar_token(rest_trim[pos..].trim());
        }
        return Ok(Value::Null);
    }
    Ok(parse_yaml_plain(t))
}

/// 按顶层逗号切分流式集合内容（尊重引号与嵌套）。
fn split_flow(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut st = 0u8;
    let mut depth = 0usize;
    for c in s.chars() {
        match st {
            0 => {
                if c == '"' {
                    st = 1;
                    cur.push(c);
                } else if c == '\'' {
                    st = 2;
                    cur.push(c);
                } else if c == '[' || c == '{' {
                    depth += 1;
                    cur.push(c);
                } else if c == ']' || c == '}' {
                    depth = depth.saturating_sub(1);
                    cur.push(c);
                } else if c == ',' && depth == 0 {
                    out.push(cur.trim().to_string());
                    cur.clear();
                } else {
                    cur.push(c);
                }
            }
            1 => {
                cur.push(c);
                if c == '\\' {
                    st = 3;
                } else if c == '"' {
                    st = 0;
                }
            }
            _ => {
                cur.push(c);
                if c == '\'' {
                    st = 0;
                }
            }
        }
    }
    out.push(cur.trim().to_string());
    Ok(out)
}

fn yaml_key(k: &str) -> Result<String, String> {
    let t = k.trim();
    if let Some(rest) = t.strip_prefix('"') {
        if let Some(body) = rest.strip_suffix('"') {
            return unescape_double(body);
        }
    }
    if let Some(rest) = t.strip_prefix('\'') {
        if let Some(body) = rest.strip_suffix('\'') {
            return Ok(body.replace("''", "'"));
        }
    }
    Ok(t.to_string())
}

/// YAML 锚点表：`&name` 定义、`*name` 引用、`<<: *name` 合并。
type YAnchors = std::collections::HashMap<String, Value>;

/// 该行是否以块标量头（`|`/`>` 及其指示符）作为值。
fn block_head_rest(trimmed: &str) -> bool {
    let v = match trimmed.strip_prefix("- ") {
        Some(r) => r.trim_start(),
        None => match split_key_colon(trimmed) {
            Some((_, r)) => r.trim(),
            None => return false,
        },
    };
    matches!(v.chars().next(), Some('|') | Some('>'))
}

/// 解析块标量头指示符：`|`/`>` 后跟可任意顺序的 `+`/`-` 与一位缩进数字。
/// 返回 (是否折叠, 是否 chomp 掉尾换行, 是否保留尾空行, 缩进指示符)。
/// 值位置上又冒出 `key: `（`a: b: c`、`a: <<: 1`）：go-yaml 报
/// `mapping values are not allowed in this context`。
/// 以 flow 集合、引号、块标量起头的都是合法值形态，直接放过；tag/anchor 起头时先剥掉
/// 该 token（`!!str b: c`、`&x b: c` 官方同样报 mapping values），剩余部分照常判定。
/// 其余形态只在顶层（跳过引号与 `[]`/`{}` 内部）出现「冒号 + 空白/行尾」时判真。
/// 剥掉值开头的 tag（`!!str`、`!<tag:yaml.org,2002:str>`）或 anchor（`&x`）token，
/// 返回其后剩余文本；token 后没有内容时返回 `None`。
fn yaml_skip_property_token(t: &str) -> Option<&str> {
    let rest = if let Some(after) = t.strip_prefix("!<") {
        let close = after.find('>')?;
        &after[close + 1..]
    } else {
        let end = t.find(char::is_whitespace).unwrap_or(t.len());
        &t[end..]
    };
    let rest = rest.trim_start();
    (!rest.is_empty()).then_some(rest)
}

fn yaml_value_has_extra_colon(rest: &str) -> bool {
    let t = rest.trim_start();
    let Some(&first) = t.as_bytes().first() else {
        return false;
    };
    if matches!(first, b'&' | b'!') {
        return match yaml_skip_property_token(t) {
            Some(rest) => yaml_value_has_extra_colon(rest),
            None => false,
        };
    }
    if matches!(first, b'[' | b'{' | b'"' | b'\'' | b'*' | b'|' | b'>') {
        return false;
    }
    let chars: Vec<char> = t.chars().collect();
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    for (i, &c) in chars.iter().enumerate() {
        if let Some(q) = quote {
            if q == '"' && c == '\\' {
                continue;
            }
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            ':' if depth == 0 && chars.get(i + 1).is_none_or(|n| n.is_whitespace()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// go-yaml 的 `scanner_error`：problem_mark 落在第 1 行时不带行号，否则 `line N:`。
fn yaml_scanner_diag(line: usize, msg: &str) -> String {
    if line <= 1 {
        format!("yaml: {msg}")
    } else {
        format!("yaml: line {line}: {msg}")
    }
}

/// 块标量头 `|`/`>` 的缩进指示符错误：`|0`（含 `|+0`）报 indentation indicator equal to 0，
/// 其余非法字符（`|x`、`|10`、`|1x`）报 did not find expected comment or line break。
/// 返回 `Some(true)` 表示「指示符为 0」。
fn block_indicator_error(v: &str) -> Option<bool> {
    let mut it = v.chars();
    match it.next()? {
        '|' | '>' => {}
        _ => return None,
    }
    let mut seen_digit = false;
    let mut zero = false;
    let mut bad = false;
    for c in it {
        match c {
            '+' | '-' => {}
            '0' if !seen_digit => {
                zero = true;
                seen_digit = true;
            }
            '1'..='9' if !seen_digit => seen_digit = true,
            _ => bad = true,
        }
    }
    if zero {
        Some(true)
    } else if bad {
        Some(false)
    } else {
        None
    }
}

/// 块标量头 `|2` 的提示缩进（dash 序之外，官方从 1..=9 只取一个数字）。
fn parse_block_indicator(v: &str) -> Option<(bool, bool, bool, Option<usize>)> {
    let mut it = v.chars();
    let first = it.next()?;
    let fold = match first {
        '|' => false,
        '>' => true,
        _ => return None,
    };
    let (mut strip, mut keep, mut hint) = (false, false, None::<usize>);
    for c in it {
        match c {
            '-' if !keep => strip = true,
            '+' if !strip => keep = true,
            '1'..='9' if hint.is_none() => hint = c.to_digit(10).map(|d| d as usize),
            _ => return None,
        }
    }
    Some((fold, strip, keep, hint))
}

/// 拆出显式 tag 前缀（`!!str`/`!foo`，不含 `!<verbatim>`），返回 (tag 名, 余下内容)。
fn split_tag_prefix(s: &str) -> (Option<String>, String) {
    let t = s.trim_start();
    let Some(body) = t.strip_prefix('!') else {
        return (None, s.to_string());
    };
    let double = body.starts_with('!');
    let body = body.strip_prefix('!').unwrap_or(body);
    if body.is_empty() {
        return (None, s.to_string());
    }
    // 逐字 tag `!<uri>`：标准 yaml.org 的 URI 映射回短名（`str`/`int`/…），
    // 其余一律视为未知 tag。
    if let Some(inner) = body.strip_prefix('<') {
        let Some(end) = inner.find('>') else {
            return (None, s.to_string());
        };
        let uri = &inner[..end];
        let name = match uri.strip_prefix("tag:yaml.org,2002:") {
            Some(k) => k.to_string(),
            None => format!("!<{uri}>"),
        };
        return (Some(name), inner[end + 1..].trim_start().to_string());
    }
    let end = body
        .find(|c: char| c.is_whitespace() || c == '&' || c == '*')
        .unwrap_or(body.len());
    let name = body[..end].to_string();
    let rest = body[end..].trim_start().to_string();
    // 单感叹号的 tag 不是标准命名空间，带 `!` 前缀返回以示区别。
    let name = if double { name } else { format!("!{name}") };
    (Some(name), rest)
}

/// 拆出 `&name` 定义前缀，返回 (锚点名, 余下内容)。
fn split_anchor_def(s: &str) -> (Option<String>, String) {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix('&') {
        let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        let name = rest[..end].to_string();
        if !name.is_empty() {
            return (Some(name), rest[end..].trim_start().to_string());
        }
    }
    (None, s.to_string())
}

/// `<<` 合并键：显式键优先，多个来源按出现顺序先到先得（go-yaml 语义）。
fn merge_into_map(map: &mut Map<String, Value>, v: Value) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                if !map.contains_key(&k) {
                    map.insert(k, val);
                }
            }
        }
        Value::Array(items) => {
            for it in items {
                merge_into_map(map, it);
            }
        }
        _ => {}
    }
}

/// 应用显式 tag：类型 tag 直接转类型，集合 tag 继续解析余下内容，未知 tag 字符串化。
fn apply_tag(tag: &str, body: &str, anchors: &YAnchors) -> Result<Value, String> {
    let bare = |b: &str| -> String {
        let b = b.trim();
        if (b.starts_with('"') && b.ends_with('"') && b.len() >= 2)
            || (b.starts_with('\'') && b.ends_with('\'') && b.len() >= 2)
        {
            b[1..b.len() - 1].to_string()
        } else {
            b.to_string()
        }
    };
    match tag {
        "str" => return Ok(Value::String(bare(body))),
        "int" => {
            let v = bare(body);
            if let Ok(i) = v.parse::<i64>() {
                return Ok(Value::from(i));
            }
            return Ok(Value::String(v));
        }
        "float" => {
            let v = bare(body);
            if let Ok(f) = v.parse::<f64>() {
                // Go `json.Marshal` 对 float64 整数值输出不带 `.0`（`!!float 1` → `1`）。
                return Ok(toml_number(f));
            }
            return Ok(Value::String(v));
        }
        "bool" => {
            let v = bare(body).to_ascii_lowercase();
            if v == "true" {
                return Ok(Value::Bool(true));
            }
            if v == "false" {
                return Ok(Value::Bool(false));
            }
            return Ok(Value::String(bare(body)));
        }
        "null" => return Ok(Value::Null),
        // `!!binary`：go-yaml 解出 []byte，官方 yaml→json 转换层按字符串落 JSON。
        "binary" => {
            use base64::Engine as _;
            let v = bare(body);
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(v.as_bytes()) {
                if let Ok(text) = String::from_utf8(bytes) {
                    return Ok(Value::String(text));
                }
            }
            return Ok(Value::String(v));
        }
        _ => {}
    }
    // 标准集合 tag：继续解析余下内容。
    if matches!(tag, "seq" | "map" | "set" | "omap" | "pairs") {
        if body.trim().is_empty() {
            return Ok(Value::Null);
        }
        return parse_value_token(body, anchors);
    }
    // 其余未知 tag：go-yaml 不做类型解析，值按字符串落地（`!foo 5` → `"5"`）。
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    Ok(Value::String(bare(body)))
}

/// 解析值 token，额外支持 flow 序列里的别名（`<<: [*a, *b]`）。
fn parse_value_token(s: &str, anchors: &YAnchors) -> Result<Value, String> {
    let t = s.trim();
    // 显式 tag（`!!str`/`!!int`/`!!float`/`!!bool`/`!!null`）：go-yaml 会按 tag 转类型，
    // 例如 `loglevel: !!int "5"` 解出来是数字，随后 json 解码报类型错。
    if let (Some(tag), body) = split_tag_prefix(t) {
        return apply_tag(&tag, &body, anchors);
    }
    if t.starts_with('[') && t.trim_end().ends_with(']') {
        let inner = &t.trim_end()[1..t.trim_end().len() - 1];
        let items = split_flow(inner)?;
        let mut arr = Vec::new();
        for it in items {
            let it = it.trim();
            if it.is_empty() {
                continue;
            }
            if let Some(name) = it.strip_prefix('*') {
                let name = name.trim();
                let Some(v) = anchors.get(name).cloned() else {
                    return Err(format!("yaml: unknown anchor '{name}' referenced"));
                };
                arr.push(v);
            } else {
                arr.push(parse_scalar_token(it)?);
            }
        }
        return Ok(Value::Array(arr));
    }
    parse_scalar_token(t)
}

/// 收集 `|`/`>` 块标量的内容（已解析出指示符）。`ind` 是块头所在行的缩进。
fn parse_block_scalar(
    lines: &[YLine],
    pos: &mut usize,
    ind: usize,
    head_line: usize,
    fold: bool,
    strip_tail: bool,
    keep: bool,
    hint: Option<usize>,
) -> Result<Value, String> {
    let block_indent = match hint {
        // 显式缩进指示符：块缩进 = 块头行缩进 + N。
        Some(n) => ind + n,
        None => {
            // 块缩进由首个非空内容行决定（块首空行不参与，官方 `>` 前导空行用例）。
            lines[*pos..]
                .iter()
                .find(|l| !l.text.trim().is_empty())
                .map(|l| l.indent)
                .filter(|&x| x > ind)
                .unwrap_or(0)
        }
    };
    let mut parts: Vec<String> = Vec::new();
    // 最后一行被吞进块内容的源行号：缩进不足的行在它上面报错（同 go-yaml）。
    let mut last_content_no = head_line;
    while *pos < lines.len() && lines[*pos].indent > ind {
        let raw_line = &lines[*pos];
        if !raw_line.text.trim().is_empty() && raw_line.indent < block_indent {
            // 缩进比块缩进浅、但又不是同级键的行：go-yaml 在最后一个内容行报
            // `did not find expected key`（`a: |\n  x\n b` → line 2）。
            return Err(format!(
                "yaml: line {last_content_no}: did not find expected key"
            ));
        }
        let pad = raw_line.indent.saturating_sub(block_indent);
        let mut s = " ".repeat(pad);
        s.push_str(&raw_line.text);
        parts.push(s);
        last_content_no = raw_line.line;
        *pos += 1;
    }
    // 尾部空行单独计数：clip 砍掉、strip 砍掉、keep 原样保留。
    let mut tail_blank = 0usize;
    while parts.last().is_some_and(|p| p.trim().is_empty()) {
        parts.pop();
        tail_blank += 1;
    }
    let mut joined = if fold {
        fold_block_parts(&parts)
    } else {
        parts.join("\n")
    };
    if keep {
        joined.push('\n');
        joined.push_str(&"\n".repeat(tail_blank));
    } else if strip_tail {
        while joined.ends_with('\n') || joined.ends_with('\r') {
            joined.pop();
        }
    } else if !joined.is_empty() {
        joined.push('\n');
    }
    Ok(Value::String(joined))
}

/// `>` 折叠：相邻普通行之间折成一个空格；空行组与「更深缩进」行（more-indented）
/// 两侧都保留换行（官方 go-yaml 与 YAML 规范一致）。
fn fold_block_parts(parts: &[String]) -> String {
    let mut out = String::new();
    let mut blanks = 0usize;
    let mut prev_more = false;
    let mut first = true;
    for p in parts {
        if p.trim().is_empty() {
            blanks += 1;
            continue;
        }
        let more = p.starts_with(' ');
        if first {
            out.push_str(&"\n".repeat(blanks));
            first = false;
        } else if blanks > 0 {
            out.push_str(&"\n".repeat(blanks));
        } else if prev_more || more {
            out.push('\n');
        } else {
            out.push(' ');
        }
        out.push_str(p);
        prev_more = more;
        blanks = 0;
    }
    out
}

fn parse_node(
    lines: &[YLine],
    pos: &mut usize,
    min_indent: usize,
    anchors: &mut YAnchors,
) -> Result<Value, String> {
    if *pos >= lines.len() {
        return Ok(Value::Null);
    }
    let cur = lines[*pos].clone();
    if cur.indent < min_indent {
        return Ok(Value::Null);
    }
    let ind = cur.indent;
    if is_dash_item(&cur.text) {
        let mut arr = Vec::new();
        while *pos < lines.len() && lines[*pos].indent == ind && is_dash_item(&lines[*pos].text) {
            let line = lines[*pos].clone();
            let after_raw = &line.text[1..];
            let after_trim = after_raw.trim_start();
            let spaces = after_raw.chars().count() - after_trim.chars().count();
            let item_indent = ind + 1 + spaces;
            let (anchor, after_owned) = split_anchor_def(after_trim);
            let after = after_owned.as_str();
            if let Some((fold, strip_tail, keep, hint)) = parse_block_indicator(after) {
                // `- |`：序列项本身是块标量。
                *pos += 1;
                let v =
                    parse_block_scalar(lines, pos, ind, line.line, fold, strip_tail, keep, hint)?;
                if let Some(name) = anchor {
                    anchors.insert(name, v.clone());
                }
                arr.push(v);
                continue;
            }
            if after.is_empty() {
                *pos += 1;
                let v = if *pos < lines.len() && lines[*pos].indent > ind {
                    parse_node(lines, pos, ind + 1, anchors)?
                } else {
                    Value::Null
                };
                if let Some(name) = anchor {
                    anchors.insert(name, v.clone());
                }
                arr.push(v);
                continue;
            }
            if let Some(name) = after.strip_prefix('*') {
                let name = name.trim();
                let Some(v) = anchors.get(name).cloned() else {
                    return Err(format!("yaml: unknown anchor '{name}' referenced"));
                };
                *pos += 1;
                arr.push(v);
                continue;
            }
            let mut sub: Vec<YLine> = vec![YLine {
                indent: item_indent,
                text: after.to_string(),
                line: line.line,
            }];
            let mut j = *pos + 1;
            while j < lines.len() && lines[j].indent > ind {
                // 批次 471（官方 y1-indent）：`- key: val` 之后，续行键必须对齐到
                // `- ` 之后的列（item_indent）或更深；落在 `(ind, item_indent)` 区间
                // （如 `- protocol: x` 下一行只缩进 3 列、而首键在第 4 列）是非法缩进，
                // go-yaml 在 dash 行报 `did not find expected '-' indicator`。
                if lines[j].indent < item_indent && !lines[j].text.is_empty() {
                    return Err(format!(
                        "yaml: line {}: did not find expected '-' indicator",
                        line.line
                    ));
                }
                sub.push(lines[j].clone());
                j += 1;
            }
            *pos = j;
            let mut sub_pos = 0usize;
            arr.push(parse_node(&sub, &mut sub_pos, 0, anchors)?);
        }
        return Ok(Value::Array(arr));
    }

    let explicit_key =
        matches!(cur.text.strip_prefix('?'), Some(r) if r.is_empty() || r.starts_with(' '));
    // 顶层只有 tag（`!!map`）后跟块集合：同值位置一样忽略 tag，按块自身类型解码。
    let only_tag = {
        let (tag, rest) = split_tag_prefix(cur.text.trim());
        let (_, body) = split_anchor_def(&rest);
        tag.is_some() && body.trim().is_empty()
    };
    if only_tag {
        *pos += 1;
        if *pos < lines.len() && lines[*pos].indent > ind {
            return parse_node(lines, pos, ind + 1, anchors);
        }
        return Ok(Value::Null);
    }
    if !explicit_key && split_key_colon(&cur.text).is_none() {
        *pos += 1;
        // go-yaml 的 flow 诊断（`did not find expected ',' or ']'`）也带行号。
        return parse_scalar_token(&cur.text).map_err(|e| with_yaml_line(cur.line, e));
    }

    let mut map = Map::new();
    // 上一个键以及它的值是否是「内联标量」（只有这种值能吃缩进续行）。
    let mut last: Option<(String, bool)> = None;
    while *pos < lines.len() {
        let line = lines[*pos].clone();
        if line.indent < ind {
            break;
        }
        if line.indent > ind {
            // plain scalar 的缩进续行：`loglevel: a\n    b` → `a b`（go-yaml 折叠）。
            if let Some((k, true)) = &last {
                if split_key_colon(&line.text).is_none() && !is_dash_item(&line.text) {
                    if let Some(Value::String(s)) = map.get_mut(k) {
                        s.push(' ');
                        s.push_str(line.text.trim());
                        *pos += 1;
                        continue;
                    }
                }
            }
            // 上一个值已是内联标量时，更深的 `key: value` 行是 go-yaml 的
            // `mapping values are not allowed in this context`（`log:\n  a\n  b: 1`）。
            if split_key_colon(&line.text).is_some() {
                return Err(format!(
                    "yaml: line {}: mapping values are not allowed in this context",
                    line.line
                ));
            }
            return Err(format!(
                "yaml: line {}: did not find expected key",
                *pos + 1
            ));
        }
        if is_dash_item(&line.text) {
            // 同一个 mapping 里已经有过键，又冒出序列项：go-yaml 在上一个键行报
            // `did not find expected key`（`log:\n  x: a\n- b` → line 2）。
            if !map.is_empty() {
                let n = line.line.saturating_sub(1).max(1);
                return Err(format!("yaml: line {n}: did not find expected key"));
            }
            break;
        }
        // 显式键 `? key`：值在紧随的 `: value` 行（可缺省，缺省即 null）。
        if let Some(rest_key) = line.text.strip_prefix('?') {
            if rest_key.is_empty() || rest_key.starts_with(' ') {
                let key = yaml_key(rest_key.trim()).map_err(|e| with_yaml_line(line.line, e))?;
                *pos += 1;
                let value = if *pos < lines.len()
                    && lines[*pos].indent == ind
                    && lines[*pos].text.starts_with(':')
                {
                    let vline = lines[*pos].clone();
                    let after = vline.text[1..].trim_start();
                    *pos += 1;
                    if after.is_empty() {
                        if *pos < lines.len() && lines[*pos].indent > ind {
                            parse_node(lines, pos, ind + 1, anchors)?
                        } else {
                            Value::Null
                        }
                    } else {
                        let after_owned = after.to_string();
                        parse_value_token(&after_owned, anchors)
                            .map_err(|e| with_yaml_line(vline.line, e))?
                    }
                } else if *pos < lines.len() && lines[*pos].indent > ind {
                    parse_node(lines, pos, ind + 1, anchors)?
                } else {
                    Value::Null
                };
                if key == "<<" {
                    merge_into_map(&mut map, value.clone());
                } else {
                    map.insert(key.clone(), value);
                }
                last = Some((key, false));
                continue;
            }
        }
        let Some((k, rest)) = split_key_colon(&line.text) else {
            // go-yaml 在扫描到该行之后的换行才报错，行号是错误行 + 1。
            return Err(format!(
                "yaml: line {}: could not find expected ':'",
                line.line + 1
            ));
        };
        let key = yaml_key(k).map_err(|e| with_yaml_line(line.line, e))?;
        // tag 与 anchor 可任意顺序出现（`!!str &x 5` 也合法），先把 tag 剥出来，
        // 剥完 anchor 再把 tag 前缀拼回去交给 `parse_value_token`。
        let (tag, rest_no_tag) = split_tag_prefix(rest);
        let (anchor, rest_owned) = split_anchor_def(&rest_no_tag);
        // anchor 可写在 tag 之前（`&b !!map`）：剥完 anchor 再补剥一次 tag。
        let (tag, rest_owned) = if tag.is_none() {
            let (t2, body2) = split_tag_prefix(&rest_owned);
            (t2, body2)
        } else {
            (tag, rest_owned)
        };
        // 值位置只有 tag（`a: !!map`）且下面跟着块集合：go-yaml 对 collection 节点
        // 忽略标量 tag，直接把块解出来（`a: !!str` + 块映射同样按映射解）。
        let rest = if tag.is_some() && rest_owned.trim().is_empty() {
            String::new()
        } else {
            match tag {
                Some(t) if rest_owned.is_empty() => format!("!!{t}"),
                Some(t) => format!("!!{t} {rest_owned}"),
                None => rest_owned,
            }
        };
        // 块标量头的缩进指示符非法（`|0`、`|10`、`|x`）：先于一切解析报 scanner 诊断。
        if let Some(zero) = block_indicator_error(&rest) {
            let msg = if zero {
                "found an indentation indicator equal to 0"
            } else {
                "did not find expected comment or line break"
            };
            return Err(yaml_scanner_diag(line.line, msg));
        }
        // 值里又出现 `key: `（`a: b: c`、`a: <<: 1`）：go-yaml 的 mapping values 诊断。
        if yaml_value_has_extra_colon(&rest) {
            return Err(yaml_scanner_diag(
                line.line,
                "mapping values are not allowed in this context",
            ));
        }
        *pos += 1;
        let value = if let Some((fold, strip_tail, keep, hint)) = parse_block_indicator(&rest) {
            parse_block_scalar(lines, pos, ind, line.line, fold, strip_tail, keep, hint)?
        } else if rest.is_empty() {
            if *pos < lines.len() && lines[*pos].indent > ind {
                let next_ind = lines[*pos].indent;
                parse_node(lines, pos, next_ind, anchors)?
            } else if *pos < lines.len()
                && lines[*pos].indent == ind
                && is_dash_item(&lines[*pos].text)
            {
                // YAML 的无缩进序列（pyyaml 默认输出形态）
                parse_node(lines, pos, ind, anchors)?
            } else {
                Value::Null
            }
        } else if let Some(name) = rest.strip_prefix('*') {
            let name = name.trim();
            let Some(v) = anchors.get(name).cloned() else {
                return Err(format!("yaml: unknown anchor '{name}' referenced"));
            };
            v
        } else {
            parse_value_token(&rest, anchors).map_err(|e| with_yaml_line(line.line, e))?
        };
        if let Some(name) = anchor {
            anchors.insert(name, value.clone());
        }
        // 内联标量（非块标量、非别名、非引用）才允许吃缩进续行。
        let inline_scalar = matches!(value, Value::String(_))
            && !rest.is_empty()
            && !rest.starts_with('|')
            && !rest.starts_with('>')
            && !rest.starts_with('*')
            && !rest.starts_with('&');
        if key == "<<" {
            merge_into_map(&mut map, value.clone());
        } else {
            map.insert(key.clone(), value);
        }
        last = Some((key, inline_scalar));
    }
    Ok(Value::Object(map))
}

/// go-yaml 在块映射/序列的值位置上遇到「引号串后面还有内容」时报固定文案。
fn yaml_flow_delta(s: &str) -> i64 {
    let b = s.as_bytes();
    let mut d: i64 = 0;
    let mut q: Option<u8> = None;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        match q {
            Some(x) => {
                if x == b'"' && c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == x {
                    q = None;
                }
                i += 1;
            }
            None => {
                match c {
                    b'"' | b'\'' => q = Some(c),
                    b'#' => break,
                    b'{' | b'[' => d += 1,
                    b'}' | b']' => d -= 1,
                    _ => {}
                }
                i += 1;
            }
        }
    }
    d
}

fn yaml_quoted_tail_error(text: &str) -> Option<String> {
    let mut depth: i64 = 0;
    for raw in text.lines() {
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if depth <= 0 {
            let (rest, is_seq) = if let Some(r) = trimmed.strip_prefix("- ") {
                (Some(r), true)
            } else if trimmed == "-" {
                (None, true)
            } else if !trimmed.starts_with(['{', '[']) {
                // 裸键后第一个冒号视为映射分隔符。
                match trimmed.find(':') {
                    Some(ci) if !trimmed[..ci].contains(['"', '\'']) => {
                        (Some(&trimmed[ci + 1..]), false)
                    }
                    Some(_) => (None, false),
                    None => (None, false),
                }
            } else {
                (None, false)
            };
            if let Some(rest) = rest {
                let v = rest.trim_start();
                let head = v.chars().next();
                if matches!(head, Some('"') | Some('\'')) {
                    let q = head.unwrap();
                    let b: Vec<char> = v.chars().collect();
                    let mut k = 1usize;
                    let mut closed = false;
                    while k < b.len() {
                        if q == '"' && b[k] == '\\' {
                            k += 2;
                            continue;
                        }
                        if q == '\'' && b[k] == '\'' && k + 1 < b.len() && b[k + 1] == '\'' {
                            k += 2;
                            continue;
                        }
                        if b[k] == q {
                            closed = true;
                            k += 1;
                            break;
                        }
                        k += 1;
                    }
                    if closed {
                        let tail: String = b[k..].iter().collect();
                        let tail = tail.trim();
                        if !tail.is_empty() && !tail.starts_with('#') {
                            return Some(if is_seq {
                                "yaml: did not find expected '-' indicator".to_string()
                            } else {
                                "yaml: did not find expected key".to_string()
                            });
                        }
                    }
                }
            }
        }
        depth += yaml_flow_delta(raw);
        if depth < 0 {
            depth = 0;
        }
    }
    None
}

/// go-yaml 的显式标签解码报错：`!!int abc` 这类按 `cannot decode !!str \`x\` as a !!int` 报。
fn yaml_tag_decode_error(text: &str) -> Option<String> {
    let mut depth: i64 = 0;
    for raw in text.lines() {
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if depth <= 0 {
            let value = if let Some(r) = trimmed.strip_prefix("- ") {
                Some(r)
            } else if !trimmed.starts_with(['{', '[']) {
                trimmed
                    .find(':')
                    .filter(|ci| !trimmed[..*ci].contains(['"', '\'']))
                    .map(|ci| &trimmed[ci + 1..])
            } else {
                None
            };
            if let Some(v) = value {
                let v = v.trim();
                for (tag, kind) in [("!!int", "int"), ("!!float", "float"), ("!!bool", "bool")] {
                    let Some(rest) = v.strip_prefix(tag) else {
                        continue;
                    };
                    if !rest.starts_with([' ', '\t']) {
                        continue;
                    }
                    let mut inner = rest.trim();
                    // 去掉引号与尾随注释。
                    if let Some(stripped) =
                        inner.strip_prefix('"').and_then(|x| x.strip_suffix('"'))
                    {
                        inner = stripped;
                    } else if let Some(stripped) =
                        inner.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))
                    {
                        inner = stripped;
                    }
                    if inner.is_empty() {
                        continue;
                    }
                    let lower = inner.to_ascii_lowercase();
                    let ok = match kind {
                        "int" => {
                            let body = lower.trim_start_matches(['+', '-']);
                            body.chars().all(|ch| ch.is_ascii_digit() || ch == '_')
                                || body.starts_with("0x")
                                || body.starts_with("0o")
                                || body.starts_with("0b")
                        }
                        "float" => {
                            let body = lower.trim_start_matches(['+', '-']);
                            !body.is_empty()
                                && (body
                                    .chars()
                                    .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | 'e' | '_'))
                                    || body == ".inf"
                                    || body == ".nan"
                                    || body == "inf"
                                    || body == "nan")
                        }
                        _ => matches!(
                            lower.as_str(),
                            "true" | "false" | "yes" | "no" | "on" | "off"
                        ),
                    };
                    if !ok {
                        return Some(format!("yaml: cannot decode !!str `{inner}` as a {tag}"));
                    }
                }
            }
        }
        depth += yaml_flow_delta(raw);
        if depth < 0 {
            depth = 0;
        }
    }
    None
}

/// go-yaml 解码期的值树：只用于 `yaml: invalid map key:` 的键字面量回显。
#[derive(Clone, Debug)]
enum Yv {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Seq(Vec<Yv>),
    Map(Vec<(Yv, Yv)>),
}

impl Yv {
    fn is_scalar(&self) -> bool {
        !matches!(self, Yv::Seq(_) | Yv::Map(_))
    }

    /// 递归找出该子树里第一个非法的 map 键（go-yaml 逐个 key-value 解，key 的子树先于本层判断）。
    fn first_bad_key(&self) -> Option<&Yv> {
        match self {
            Yv::Seq(items) => items.iter().find_map(|e| e.first_bad_key()),
            Yv::Map(entries) => {
                for (k, v) in entries {
                    if let Some(bad) = k.first_bad_key() {
                        return Some(bad);
                    }
                    if !k.is_scalar() {
                        return Some(k);
                    }
                    if let Some(bad) = v.first_bad_key() {
                        return Some(bad);
                    }
                }
                None
            }
            _ => None,
        }
    }
}

/// 键在 Go fmt 里的排序档位：nil 最前，其余按动态类型名逆序（string > int > float64 > bool）。
fn yv_rank(v: &Yv) -> u8 {
    match v {
        Yv::Null => 0,
        Yv::Str(_) => 1,
        Yv::Int(_) => 2,
        Yv::Float(_) => 3,
        Yv::Bool(_) => 4,
        Yv::Seq(_) => 5,
        Yv::Map(_) => 6,
    }
}

fn yv_key_cmp(a: &Yv, b: &Yv) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (ra, rb) = (yv_rank(a), yv_rank(b));
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (Yv::Str(x), Yv::Str(y)) => x.as_bytes().cmp(y.as_bytes()),
        (Yv::Int(x), Yv::Int(y)) => x.cmp(y),
        (Yv::Float(x), Yv::Float(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (Yv::Bool(x), Yv::Bool(y)) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

/// Go `strconv.Quote` 的近似：可打印字符原样，控制字符与引号/反斜杠转义。
fn yv_go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go fmt 的 float 打印：最短往返形式，整数不带 `.0`。
fn yv_go_float(f: f64) -> String {
    if f.fract() == 0.0 && f.abs() < 1e15 {
        return format!("{}", f as i64);
    }
    format!("{f}")
}

/// Go fmt 对 interface 值用 `%#v` 的形态：`[]interface {}{...}` / `map[interface {}]interface {}{...}`。
fn yv_go_repr(v: &Yv) -> String {
    match v {
        Yv::Null => "interface {}(nil)".to_string(),
        Yv::Bool(b) => b.to_string(),
        Yv::Int(i) => i.to_string(),
        Yv::Float(f) => yv_go_float(*f),
        Yv::Str(s) => yv_go_quote(s),
        Yv::Seq(items) => {
            let body: Vec<String> = items.iter().map(yv_go_repr).collect();
            format!("[]interface {{}}{{{}}}", body.join(", "))
        }
        Yv::Map(entries) => {
            let mut sorted: Vec<&(Yv, Yv)> = entries.iter().collect();
            sorted.sort_by(|a, b| yv_key_cmp(&a.0, &b.0));
            let body: Vec<String> = sorted
                .iter()
                .map(|(k, v)| format!("{}:{}", yv_go_repr(k), yv_go_repr(v)))
                .collect();
            format!("map[interface {{}}]interface {{}}{{{}}}", body.join(", "))
        }
    }
}

/// 标量文本 → Yv（与 `parse_yaml_plain` 同一套 go-yaml 类型判定）。
fn yv_scalar(t: &str) -> Yv {
    let t = t.trim();
    if let Some(rest) = t.strip_prefix('"') {
        if let Some(body) = rest.strip_suffix('"') {
            if let Ok(s) = unescape_double(body) {
                return Yv::Str(s);
            }
        }
    }
    if let Some(rest) = t.strip_prefix('\'') {
        if let Some(body) = rest.strip_suffix('\'') {
            return Yv::Str(body.replace("''", "'"));
        }
    }
    match parse_yaml_plain(t) {
        Value::Null => Yv::Null,
        Value::Bool(b) => Yv::Bool(b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Yv::Int(i),
            None => Yv::Float(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => Yv::Str(s),
        other => Yv::Str(other.to_string()),
    }
}

/// flow 集合文本 → Yv；无法确定结构时按标量处理（交给 upper 判定，宁可不误报）。
fn parse_flow_yv(s: &str) -> Yv {
    let t = s.trim();
    let end = t.trim_end();
    if let Some(inner) = end.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let items = match split_flow(inner) {
            Ok(v) => v,
            Err(_) => return yv_scalar(t),
        };
        let mut out = Vec::new();
        for it in items {
            if it.trim().is_empty() {
                continue;
            }
            out.push(parse_flow_yv(&it));
        }
        return Yv::Seq(out);
    }
    if let Some(inner) = end.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        let items = match split_flow(inner) {
            Ok(v) => v,
            Err(_) => return yv_scalar(t),
        };
        let mut entries: Vec<(Yv, Yv)> = Vec::new();
        for it in items {
            let mut it = it.trim();
            if it.is_empty() {
                continue;
            }
            // flow 映射里的显式键 `{? [a] : 1}`：`?` 只是键指示符。
            if let Some(rest) = it.strip_prefix('?') {
                if rest.is_empty() || rest.starts_with(' ') {
                    it = rest.trim();
                }
            }
            let Some((k, v)) = split_key_colon(it) else {
                return yv_scalar(t);
            };
            let key = parse_flow_yv(k);
            let val = parse_flow_yv(v);
            // 重复键保留后值（go-yaml 后写覆盖），位置沿用首次出现。
            if let Some(slot) = entries.iter_mut().find(|(ek, _)| {
                yv_rank(ek) == yv_rank(&key)
                    && yv_go_repr(ek) == yv_go_repr(&key)
                    && ek.is_scalar()
                    && key.is_scalar()
            }) {
                slot.1 = val;
            } else {
                entries.push((key, val));
            }
        }
        return Yv::Map(entries);
    }
    yv_scalar(t)
}

/// 块结构扫描器：只为定位「非标量 map key」并按 go-yaml 的文档顺序报第一个。
struct KeyScan {
    pos: usize,
    bad: Option<Yv>,
    /// `&name` 定义的锚点值：键/值位置上的 `*name` 会取用它（`? *k` 解出非标量键）。
    anchors: std::collections::HashMap<String, Yv>,
}

impl KeyScan {
    fn check_key(&mut self, k: &Yv) {
        if self.bad.is_some() {
            return;
        }
        if let Some(bad) = k.first_bad_key() {
            self.bad = Some(bad.clone());
        } else if !k.is_scalar() {
            self.bad = Some(k.clone());
        }
    }

    fn check_value(&mut self, v: &Yv) {
        if self.bad.is_some() {
            return;
        }
        if let Some(bad) = v.first_bad_key() {
            self.bad = Some(bad.clone());
        }
    }

    fn skip_block_scalar(&mut self, lines: &[YLine], ind: usize) {
        while self.pos < lines.len() && lines[self.pos].indent > ind {
            self.pos += 1;
        }
    }

    fn node(&mut self, lines: &[YLine], min_indent: usize) -> Yv {
        if self.bad.is_some() {
            return Yv::Null;
        }
        while self.pos < lines.len() && lines[self.pos].text.trim().is_empty() {
            self.pos += 1;
        }
        if self.pos >= lines.len() {
            return Yv::Null;
        }
        let cur = &lines[self.pos];
        if cur.indent < min_indent {
            return Yv::Null;
        }
        let ind = cur.indent;
        let text = cur.text.trim().to_string();
        if is_dash_item(&text) {
            return self.seq(lines, ind, &text);
        }
        // 整行 flow 集合（`{[a]: 1}`）：内部 key 同样受 map key 限制。
        let whole_flow = (text.starts_with('[') && text.ends_with(']'))
            || (text.starts_with('{') && text.ends_with('}'));
        if whole_flow && yaml_flow_delta(&text) == 0 {
            self.pos += 1;
            let v = parse_flow_yv(&text);
            self.check_value(&v);
            return v;
        }
        let is_explicit =
            matches!(text.strip_prefix('?'), Some(r) if r.is_empty() || r.starts_with(' '));
        if !is_explicit && split_key_colon(&text).is_none() {
            self.pos += 1;
            if text.starts_with('[') || text.starts_with('{') {
                let v = parse_flow_yv(&text);
                self.check_value(&v);
                return v;
            }
            return yv_scalar(&text);
        }
        self.map(lines, ind)
    }

    fn seq(&mut self, lines: &[YLine], ind: usize, _text: &str) -> Yv {
        let mut items = Vec::new();
        while self.pos < lines.len() {
            let line = lines[self.pos].clone();
            if line.indent != ind || !is_dash_item(line.text.trim()) {
                break;
            }
            let after_raw = &line.text.trim()[1..];
            let after = after_raw.trim_start().to_string();
            let spaces = after_raw.chars().count() - after_raw.trim_start().chars().count();
            let item_indent = ind + 1 + spaces;
            self.pos += 1;
            if after.is_empty() {
                let v = if self.pos < lines.len() && lines[self.pos].indent > ind {
                    self.node(lines, ind + 1)
                } else {
                    Yv::Null
                };
                items.push(v);
            } else if parse_block_indicator(&after).is_some() {
                self.skip_block_scalar(lines, ind);
                items.push(Yv::Null);
            } else {
                let mut sub: Vec<YLine> = vec![YLine {
                    indent: item_indent,
                    text: after.clone(),
                    line: line.line,
                }];
                while self.pos < lines.len() && lines[self.pos].indent > ind {
                    sub.push(lines[self.pos].clone());
                    self.pos += 1;
                }
                let mut s = KeyScan {
                    pos: 0,
                    bad: self.bad.take(),
                    anchors: std::mem::take(&mut self.anchors),
                };
                let v = s.node(&sub, 0);
                self.bad = s.bad;
                self.anchors = s.anchors;
                items.push(v);
            }
        }
        Yv::Seq(items)
    }

    fn map(&mut self, lines: &[YLine], ind: usize) -> Yv {
        let mut entries: Vec<(Yv, Yv)> = Vec::new();
        while self.pos < lines.len() {
            let line = lines[self.pos].clone();
            if line.indent < ind {
                break;
            }
            if line.indent > ind {
                // 上一行的缩进续行 / 块标量内容，与键判定无关。
                self.pos += 1;
                continue;
            }
            let text = line.text.trim().to_string();
            if is_dash_item(&text) {
                break;
            }
            let explicit = text
                .strip_prefix('?')
                .filter(|r| r.is_empty() || r.starts_with(' '));
            if let Some(rest) = explicit {
                let body = rest.trim().to_string();
                let key = if body.is_empty() {
                    self.pos += 1;
                    if self.pos < lines.len() && lines[self.pos].indent > ind {
                        self.node(lines, ind + 1)
                    } else {
                        Yv::Null
                    }
                } else if body.starts_with('[') || body.starts_with('{') {
                    self.pos += 1;
                    let mut buf = body.clone();
                    while yaml_flow_delta(&buf) != 0
                        && self.pos < lines.len()
                        && lines[self.pos].indent > ind
                    {
                        buf.push(' ');
                        buf.push_str(lines[self.pos].text.trim());
                        self.pos += 1;
                    }
                    parse_flow_yv(&buf)
                } else if let Some(name) = body.strip_prefix('*') {
                    self.pos += 1;
                    self.anchors.get(name.trim()).cloned().unwrap_or(Yv::Null)
                } else if is_dash_item(&body) || split_key_colon(&body).is_some() {
                    let mut sub: Vec<YLine> = vec![YLine {
                        indent: ind + 2,
                        text: body.clone(),
                        line: line.line,
                    }];
                    self.pos += 1;
                    while self.pos < lines.len() && lines[self.pos].indent > ind {
                        sub.push(lines[self.pos].clone());
                        self.pos += 1;
                    }
                    let mut s = KeyScan {
                        pos: 0,
                        bad: self.bad.take(),
                        anchors: std::mem::take(&mut self.anchors),
                    };
                    let v = s.node(&sub, 0);
                    self.bad = s.bad;
                    self.anchors = s.anchors;
                    v
                } else {
                    self.pos += 1;
                    yv_scalar(&body)
                };
                self.check_key(&key);
                let value = self.explicit_value(lines, ind);
                entries.push((key, value));
                continue;
            }
            let Some((k, rest)) = split_key_colon(&text) else {
                self.pos += 1;
                continue;
            };
            let key = if k.trim().starts_with('[') || k.trim().starts_with('{') {
                parse_flow_yv(k)
            } else {
                yv_scalar(k)
            };
            self.check_key(&key);
            self.pos += 1;
            let rest = rest.trim().to_string();
            let value = if parse_block_indicator(&rest).is_some() {
                self.skip_block_scalar(lines, ind);
                Yv::Null
            } else if rest.is_empty() {
                if self.pos < lines.len() && lines[self.pos].indent > ind {
                    let ni = lines[self.pos].indent;
                    self.node(lines, ni)
                } else if self.pos < lines.len()
                    && lines[self.pos].indent == ind
                    && is_dash_item(lines[self.pos].text.trim())
                {
                    self.node(lines, ind)
                } else {
                    Yv::Null
                }
            } else if rest.starts_with('&') {
                let (name, body) = split_anchor_def(&rest);
                let body = body.trim().to_string();
                let v = if body.is_empty() {
                    if self.pos < lines.len() && lines[self.pos].indent > ind {
                        let ni = lines[self.pos].indent;
                        self.node(lines, ni)
                    } else {
                        Yv::Null
                    }
                } else {
                    let v = parse_flow_yv(&body);
                    self.check_value(&v);
                    v
                };
                if let Some(n) = name {
                    self.anchors.insert(n, v.clone());
                }
                v
            } else if let Some(name) = rest.strip_prefix('*') {
                self.anchors.get(name.trim()).cloned().unwrap_or(Yv::Null)
            } else {
                let v = parse_flow_yv(&rest);
                self.check_value(&v);
                v
            };
            entries.push((key, value));
        }
        Yv::Map(entries)
    }

    /// 显式键之后的 `: value` 行（或下一层块）。
    fn explicit_value(&mut self, lines: &[YLine], ind: usize) -> Yv {
        if self.pos < lines.len()
            && lines[self.pos].indent == ind
            && lines[self.pos].text.trim_start().starts_with(':')
        {
            let vl = lines[self.pos].clone();
            let after = vl.text.trim_start()[1..].trim_start().to_string();
            self.pos += 1;
            if after.is_empty() {
                if self.pos < lines.len() && lines[self.pos].indent > ind {
                    return self.node(lines, ind + 1);
                }
                return Yv::Null;
            }
            let v = parse_flow_yv(&after);
            self.check_value(&v);
            return v;
        }
        if self.pos < lines.len() && lines[self.pos].indent > ind {
            return self.node(lines, ind + 1);
        }
        Yv::Null
    }
}

/// go-yaml 把 mapping 的 key 解成 `interface{}`：序列/映射键不能作 Go map 键，
/// 官方在 `yaml.Unmarshal` 阶段报 `yaml: invalid map key: <Go %#v>`。
fn yaml_complex_key_error(lines: &[YLine]) -> Option<String> {
    let mut s = KeyScan {
        pos: 0,
        bad: None,
        anchors: std::collections::HashMap::new(),
    };
    let _ = s.node(lines, 0);
    s.bad
        .map(|k| format!("yaml: invalid map key: {}", yv_go_repr(&k)))
}

pub fn yaml_to_json(text: &str) -> Result<Value, String> {
    // go-yaml 在扫描前吃掉开头的 UTF-8 BOM；不剥会让首行的键变成 `\u{feff}outbounds`，
    // `-test` 下看不出来（未知键本就被忽略），但 `-dump` 会把它当未知键丢掉、只剩 `{}`。
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // 块值位置上的「引号串后还有内容」按 go-yaml 报错。
    if let Some(e) = yaml_quoted_tail_error(text) {
        return Err(e);
    }
    // 显式标签解码失败（`!!int abc`）按 go-yaml 报错。
    if let Some(e) = yaml_tag_decode_error(text) {
        return Err(e);
    }
    // 双引号转义与 `!!` 空 tag 的 scanner 级诊断（`\q`、`\xzz`、`k: !!`）。
    if let Some(e) = yaml_scalar_lex_diag(text) {
        return Err(e);
    }
    // `!!binary` 的 base64 解码失败。
    if let Some(e) = yaml_binary_tag_error(text) {
        return Err(e);
    }
    // 块序列之后无法并入的行（`- 1` 之后跟不缩进的 mapping key）。
    if let Some(e) = yaml_block_seq_tail_error(text) {
        return Err(e);
    }
    // JSON 是 YAML 1.2 的子集，官方 `yaml.v3` 直接吃 JSON 文本（`-format yaml` + JSON 配置
    // 是常见组合）。以 `{`/`[` 开头的输入先按 JSON 试一次，失败再回落到本仓的 YAML 解析。
    let head = text.trim_start();
    if head.starts_with('{') || head.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<Value>(head) {
            return Ok(sort_keys_deep(&v));
        }
    }
    let lines = yaml_lines(text)?;
    if lines.is_empty() {
        return Ok(Value::Null);
    }
    let mut pos = 0usize;
    let indent = lines[0].indent;
    let mut anchors: YAnchors = YAnchors::new();
    let v = parse_node(&lines, &mut pos, indent, &mut anchors).map_err(|e| {
        // 批次 471（官方 y2-unclosed-quote）：未闭合引号在 go-yaml 里报到 EOF 行
        // （末内容行 +1），而不是引号所在行；这里统一覆盖成 EOF 行号。
        if e.contains("found unexpected end of stream") {
            let eof_line = text.lines().count() + 1;
            format!("yaml: line {eof_line}: found unexpected end of stream")
        } else {
            e
        }
    })?;
    // 解码期：go-yaml 把 mapping 的 key 解成 interface{}，序列/映射键在解码时报错，
    // 早于后续的类型转换；解析期语法错已在 `parse_node` 里先行返回。
    if let Some(e) = yaml_complex_key_error(&lines) {
        return Err(e);
    }
    // 首节点是标量时，后续行按 plain scalar 折叠规则并进来（换行折成空格），
    // 整份文档仍是一个字符串标量（`// c\n{...}` → `"// c {...}"`）。
    let mut v = v;
    if pos < lines.len() && !v.is_object() && !v.is_array() && !is_single_line_flow(&lines[0].text)
    {
        let mut buf = match &v {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        while pos < lines.len() {
            let t = lines[pos].text.trim();
            pos += 1;
            if t.is_empty() {
                continue;
            }
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(t);
        }
        v = Value::String(buf);
    }
    if pos < lines.len() {
        // 官方 `yaml.Unmarshal` 只解第一个文档：首行是完整 flow collection（`[…]`/`{…}`）
        // 时后面还跟着别的节点会被直接忽略，不报「多余内容」。
        if !is_single_line_flow(&lines[0].text) {
            return Err(format!(
                "yaml: line {}: did not find expected node content",
                pos + 1
            ));
        }
    }
    Ok(sort_keys_deep(&v))
}

/// 整行是不是一个闭合的 flow collection（`[a, b]` / `{a: 1}`），字符串内容不计括号。
fn is_single_line_flow(text: &str) -> bool {
    let t = text.trim();
    if !(t.starts_with('[') || t.starts_with('{')) {
        return false;
    }
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut esc = false;
    for (i, c) in t.char_indices() {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '[' | '{' => depth += 1,
            ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return t[i + c.len_utf8()..].trim().is_empty();
                }
            }
            _ => {}
        }
    }
    false
}

// ---------------------------------------------------------------- TOML

fn toml_number(f: f64) -> Value {
    if f.is_finite() && f.fract() == 0.0 && f.abs() <= 9.007_199_254_740_992e15 {
        return Value::from(f as i64);
    }
    serde_json::Number::from_f64(f)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn toml_table_to_json(t: &toml_edit::Table) -> Value {
    let mut map = Map::new();
    for (k, item) in t.iter() {
        map.insert(k.to_string(), toml_item_to_json(item));
    }
    Value::Object(map)
}

fn toml_item_to_json(item: &toml_edit::Item) -> Value {
    match item {
        toml_edit::Item::Value(v) => toml_value_to_json(v),
        toml_edit::Item::Table(t) => toml_table_to_json(t),
        toml_edit::Item::ArrayOfTables(a) => {
            Value::Array(a.iter().map(toml_table_to_json).collect())
        }
        toml_edit::Item::None => Value::Null,
    }
}

fn toml_value_to_json(v: &toml_edit::Value) -> Value {
    if let Some(s) = v.as_str() {
        return Value::String(s.to_string());
    }
    if let Some(i) = v.as_integer() {
        return Value::from(i);
    }
    if let Some(f) = v.as_float() {
        return toml_number(f);
    }
    if let Some(b) = v.as_bool() {
        return Value::Bool(b);
    }
    if let Some(d) = v.as_datetime() {
        // 官方 pelletier/go-toml 解为 time.Time，json.Marshal 得到 RFC3339 字符串。
        return Value::String(d.to_string());
    }
    if let Some(a) = v.as_array() {
        return Value::Array(a.iter().map(toml_value_to_json).collect());
    }
    if let Some(t) = v.as_inline_table() {
        let mut map = Map::new();
        for (k, item) in t.iter() {
            map.insert(k.to_string(), toml_value_to_json(item));
        }
        return Value::Object(map);
    }
    Value::Null
}

/// 从 `s` 的第 0 字节起量出「一个 toml 值」的结束位置（引号串、配平括号、裸 token）。
fn toml_value_span(s: &str) -> usize {
    let b = s.as_bytes();
    match b.first() {
        Some(b'"') | Some(b'\'') => {
            let q = b[0];
            let triple = b.len() >= 3 && b[1] == q && b[2] == q;
            let mut i = if triple { 3 } else { 1 };
            while i < b.len() {
                if b[i] == b'\\' && q == b'"' {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    if !triple {
                        return i + 1;
                    }
                    if i + 2 < b.len() && b[i + 1] == q && b[i + 2] == q {
                        return i + 3;
                    }
                }
                i += 1;
            }
            b.len()
        }
        Some(b'[') | Some(b'{') => {
            let (open, close) = if b[0] == b'[' {
                (b'[', b']')
            } else {
                (b'{', b'}')
            };
            let mut depth = 0i32;
            let mut i = 0usize;
            while i < b.len() {
                if b[i] == b'"' || b[i] == b'\'' {
                    let q = b[i];
                    i += 1;
                    while i < b.len() && b[i] != q {
                        i += 1;
                    }
                } else if b[i] == open {
                    depth += 1;
                } else if b[i] == close {
                    depth -= 1;
                    if depth == 0 {
                        return i + 1;
                    }
                }
                i += 1;
            }
            b.len()
        }
        _ => {
            let mut i = 0usize;
            while i < b.len() && b[i] != b' ' && b[i] != b'\t' && b[i] != b',' {
                i += 1;
            }
            i
        }
    }
}

/// 值后面多出来的 token 在官方 go-toml 里的回显形态；第二项表示官方 mark 落在
/// token 内容起点（引号串、`[` 之后），列号要比 token 起点再 +1。
fn toml_misplaced_desc(tok: &str) -> (String, bool) {
    let low = tok.to_ascii_lowercase();
    let bare = low.trim_start_matches(['+', '-']);
    if let Some(inner) = tok.strip_prefix('[') {
        let inner = inner.trim_end_matches(']').trim();
        if inner.is_empty() {
            return ("\"]\", was expecting a table key".to_string(), true);
        }
        let first = &inner[..toml_value_span(inner)];
        let c = first.chars().next().unwrap_or(']');
        if c.is_ascii_digit() {
            return (format!("\"{first}\", was expecting a table key"), true);
        }
        if c == ']' {
            return ("\"]\", was expecting a table key".to_string(), true);
        }
        return (
            format!("no value can start with {c}, was expecting a table key"),
            true,
        );
    }
    if tok.starts_with('\\') {
        // go-toml 把裸反斜杠当「值不能以该字符开头」。
        return (
            "parsing error: no value can start with \\".to_string(),
            false,
        );
    }
    if tok.starts_with('{') {
        return ("{".to_string(), false);
    }
    if tok.starts_with('"') || tok.starts_with('\'') {
        return ("String".to_string(), true);
    }
    if bare == "true" {
        return ("True".to_string(), false);
    }
    if bare == "false" {
        return ("False".to_string(), false);
    }
    if bare == "inf" {
        return ("Inf".to_string(), false);
    }
    if bare == "nan" {
        return ("NaN".to_string(), false);
    }
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    let parts: Vec<&str> = tok.split(['T', 't', ' ']).collect();
    let date_like = parts[0].split('-').count() == 3 && parts[0].split('-').all(digits);
    if date_like {
        return ("LocalDate".to_string(), false);
    }
    if tok.contains(':') && tok.split(':').count() == 3 && tok.split(':').all(digits) {
        return ("LocalTime".to_string(), false);
    }
    let body = tok.trim_start_matches(['+', '-']);
    if digits(body) || body.starts_with("0x") || body.starts_with("0o") || body.starts_with("0b") {
        return ("Integer".to_string(), false);
    }
    if body.chars().next().is_some_and(|c| c.is_ascii_digit())
        && (body.contains('.') || body.contains('e') || body.contains('E'))
    {
        return ("Float".to_string(), false);
    }
    let c = tok.chars().next().unwrap_or(' ');
    if c.is_ascii_alphabetic() || !c.is_ascii() {
        return (format!("parsing error: no value can start with {c}"), false);
    }
    (c.to_string(), false)
}

/// toml 里出现 `inf`/`nan` 时官方 `json.Marshal` 报 `json: unsupported value: ±Inf|NaN`。
fn toml_non_finite_tag(text: &str) -> Option<&'static str> {
    fn scan_value(v: &toml_edit::Value) -> Option<&'static str> {
        if let Some(f) = v.as_float() {
            if f.is_infinite() {
                return Some(if f > 0.0 { "+Inf" } else { "-Inf" });
            }
            if f.is_nan() {
                return Some("NaN");
            }
        }
        if let Some(a) = v.as_array() {
            for item in a.iter() {
                if let Some(t) = scan_value(item) {
                    return Some(t);
                }
            }
        }
        if let Some(t) = v.as_inline_table() {
            for (_, item) in t.iter() {
                if let Some(x) = scan_value(item) {
                    return Some(x);
                }
            }
        }
        None
    }
    fn scan_item(i: &toml_edit::Item) -> Option<&'static str> {
        match i {
            toml_edit::Item::Value(v) => scan_value(v),
            toml_edit::Item::Table(t) => {
                for (_, item) in t.iter() {
                    if let Some(x) = scan_item(item) {
                        return Some(x);
                    }
                }
                None
            }
            toml_edit::Item::ArrayOfTables(ts) => {
                for t in ts.iter() {
                    for (_, item) in t.iter() {
                        if let Some(x) = scan_item(item) {
                            return Some(x);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }
    let doc: toml_edit::DocumentMut = text.parse().ok()?;
    for (_, item) in doc.as_table().iter() {
        if let Some(t) = scan_item(item) {
            return Some(t);
        }
    }
    None
}

/// 把 `toml_edit` 的多行诊断压成官方 `go-toml` 的单行形态 `(line, col): <消息>`（批次 314）。
///
/// 措辞仍不同（不同解析库），只把形态对齐，便于错误链单行阅读。
/// 批次 471：对官方 oracle 已取证的三类语法错（缺 `=`、重复键、非法裸值）做**定点文案/坐标
/// 映射**，对齐 pelletier/go-toml/v2 的末句；其余解析错仍走通用兜底（开放大类）。
/// 单个 toml token 的结束位置：引号串跳到配对引号，`[`/`{` 只取一字符（够判形态），
/// 其余裸内容到空白为止。
fn toml_token_end(line: &str, start: usize) -> usize {
    let b = line.as_bytes();
    match b.get(start) {
        Some(b'"') | Some(b'\'') => {
            let q = b[start];
            let mut i = start + 1;
            while i < b.len() {
                if b[i] == b'\\' && q == b'"' {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    return i + 1;
                }
                i += 1;
            }
            b.len()
        }
        Some(b'[') | Some(b'{') => start + 1,
        _ => {
            let mut i = start;
            while i < b.len() && b[i] != b' ' && b[i] != b'\t' {
                i += 1;
            }
            i
        }
    }
}

/// 行内第二个 token（含起止字节下标）；只有键名时返回 `None`。
fn toml_second_token(line: &str) -> Option<(&str, usize, usize)> {
    let b = line.as_bytes();
    if b.is_empty() {
        return None;
    }
    let mut i = toml_token_end(line, 0);
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    let end = toml_token_end(line, i);
    Some((&line[i..end], i, end))
}

/// 扫描裸 local date（`YYYY-MM-DD`）并复刻 go-toml v1 的诊断：值后面既没有 `T` 也没有
/// 空格+时间时，官方直接报 `incorrect date/time separation character`（数组内层报
/// `missing comma`），toml_edit 按 TOML 1.0 会接受。
/// 值 token 的结束位置（空白、`,`、`]`、`#` 或行尾）。
fn toml_char_token_end(c: &[char], start: usize) -> usize {
    let mut k = start;
    while k < c.len() {
        match c[k] {
            ' ' | '\t' | ',' | ']' | '#' => break,
            _ => k += 1,
        }
    }
    k
}

fn toml_time_tail_error(
    c: &[char],
    ti: usize,
    s: usize,
    line_no: usize,
    full: &str,
) -> Option<String> {
    let tail_col = s + 11;
    let off_col = s + 19;
    let ch = |k: usize| c.get(k).copied();
    let nots = |k: usize| match ch(k) {
        Some(x) => x.to_string(),
        None => String::new(),
    };
    let mut p = ti + 1;
    let digits = |p: &mut usize, n: usize| -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            match ch(*p) {
                Some(d) if d.is_ascii_digit() => {
                    v = v * 10 + (d as u32 - '0' as u32);
                    *p += 1;
                }
                _ => return None,
            }
        }
        Some(v)
    };
    let hour = match digits(&mut p, 2) {
        Some(v) => v,
        None => {
            return Some(format!(
                "({line_no}, {tail_col}): parsing error: invalid hour digit in time: {}",
                nots(p)
            ))
        }
    };
    if ch(p) != Some(':') {
        return Some(format!(
            "({line_no}, {tail_col}): parsing error: time hour/minute separator should be :, not {}",
            nots(p)
        ));
    }
    p += 1;
    let minute = match digits(&mut p, 2) {
        Some(v) => v,
        None => {
            return Some(format!(
                "({line_no}, {tail_col}): parsing error: invalid minute digit in time: {}",
                nots(p)
            ))
        }
    };
    if ch(p) != Some(':') {
        return Some(format!(
            "({line_no}, {tail_col}): parsing error: time minute/second separator should be :, not {}",
            nots(p)
        ));
    }
    p += 1;
    let second = match digits(&mut p, 2) {
        Some(v) => v,
        None => {
            return Some(format!(
                "({line_no}, {tail_col}): parsing error: invalid second digit in time: {}",
                nots(p)
            ))
        }
    };
    // 官方把越界值交给 Go time.Parse：带时区（`Z` / `±hh:mm`）时能走到范围检查，
    // 报 `<full>: <unit> out of range`；缺时区时布局先不匹配，回显 `cannot parse ... as "t"`。
    if hour > 23 || minute > 59 || second > 59 {
        let unit = if hour > 23 {
            "hour"
        } else if minute > 59 {
            "minute"
        } else {
            "second"
        };
        let mut q = p;
        if ch(q) == Some('.') {
            q += 1;
            while matches!(ch(q), Some(d) if d.is_ascii_digit()) {
                q += 1;
            }
        }
        let has_zone = matches!(ch(q), Some('Z') | Some('z') | Some('+') | Some('-'));
        if has_zone {
            let end = toml_char_token_end(c, ti + 1);
            let body: String = c[s - 1..end].iter().collect();
            // 官方回显统一用 `T` 连接日期与时间（`1979-05-27 25:00:00Z` → `...T25:00:00Z`）。
            let body = if body.chars().nth(10) == Some(' ') {
                format!("{}T{}", &body[..10], &body[11..])
            } else {
                body
            };
            return Some(format!(
                "({line_no}, {s}): parsing time \"{body}\": {unit} out of range"
            ));
        }
        let suffix: String = c[ti..toml_char_token_end(c, ti)].iter().collect();
        let _ = full;
        return Some(format!(
            "({line_no}, {s}): parsing time \"{full}\" as \"2006-01-02t15:04:05.999999999\": cannot parse \"{suffix}\" as \"t\""
        ));
    }
    if ch(p) == Some('.') {
        p += 1;
        if !matches!(ch(p), Some(d) if d.is_ascii_digit()) {
            return Some(format!(
                "({line_no}, {tail_col}): parsing error: expected at least one digit in time's fraction, not {}",
                nots(p)
            ));
        }
        while matches!(ch(p), Some(d) if d.is_ascii_digit()) {
            p += 1;
        }
    }
    match ch(p) {
        None => None,
        Some('Z') | Some('z') => match ch(p + 1) {
            None => None,
            Some(d) if d.is_ascii_digit() => Some(format!(
                "({line_no}, {}): parsing error: time minute/second separator should be :, not ",
                off_col + 1
            )),
            Some(_) => Some(format!(
                "({line_no}, {}): parsing error: no value can start with {}",
                off_col + 1,
                nots(p + 1)
            )),
        },
        Some('+') | Some('-') => {
            let mut q = p + 1;
            if digits(&mut q, 2).is_none() {
                return Some(format!(
                    "({line_no}, {off_col}): parsing error: invalid hour digit in time offset: {}",
                    nots(q)
                ));
            }
            if ch(q) != Some(':') {
                return Some(format!(
                    "({line_no}, {off_col}): parsing error: time offset hour/minute separator should be :, not {}",
                    nots(q)
                ));
            }
            q += 1;
            if digits(&mut q, 2).is_none() {
                return Some(format!(
                    "({line_no}, {off_col}): parsing error: invalid minute digit in time offset: {}",
                    nots(q)
                ));
            }
            ch(q).map(|x| {
                format!(
                    "({line_no}, {}): parsing error: no value can start with {x}",
                    q + 1
                )
            })
        }
        Some(x) => Some(format!(
            "({line_no}, {off_col}): parsing error: no value can start with {x}"
        )),
    }
}

/// 扫描 local date/time 值，复刻 go-toml v1 的词法与 Go `time.Parse` 的报错文案。
/// 该月实际天数（含闰年），供 toml 裸日期的 `day out of range` 判定。
fn toml_days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 31,
    }
}

fn toml_date_error(text: &str) -> Option<String> {
    let mut ml: Option<char> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let mut rest = raw;
        if let Some(q) = ml {
            let delim = if q == '"' { "\"\"\"" } else { "'''" };
            match rest.find(delim) {
                Some(i) => {
                    rest = &rest[i + 3..];
                    ml = None;
                }
                None => continue,
            }
        }
        if rest.matches("\"\"\"").count() % 2 == 1 {
            ml = Some('"');
        } else if rest.matches("'''").count() % 2 == 1 {
            ml = Some('\'');
        }
        let c: Vec<char> = rest.chars().collect();
        let mut i = 0usize;
        let mut quote: Option<char> = None;
        let mut depth = 0usize;
        while i < c.len() {
            let x = c[i];
            if let Some(q) = quote {
                if q == '"' && x == '\\' {
                    i += 2;
                    continue;
                }
                if x == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match x {
                '"' | '\'' => quote = Some(x),
                '#' => break,
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                d if d.is_ascii_digit() => {
                    // 只有落在「值位置」上的 date 才归本次校验；值后多余 token 仍交 toml_edit。
                    let mut k = i;
                    while k > 0 && matches!(c[k - 1], ' ' | '\t') {
                        k -= 1;
                    }
                    if !(k == 0 || matches!(c[k - 1], '=' | '[' | ',')) {
                        i += 1;
                        continue;
                    }
                    if matches!(c.get(i + 1), Some(':'))
                        && matches!(c.get(i + 2), Some(n) if n.is_ascii_digit())
                    {
                        // 单位数小时：官方先把前导整数当值，冒号处报无法开始新值。
                        return Some(format!(
                            "({line_no}, {}): parsing error: no value can start with :",
                            i + 2
                        ));
                    }
                    if let Some(e) = toml_local_time_error(&c, i, line_no, depth) {
                        return Some(e);
                    }
                    if let Some(e) = toml_short_date_error(&c, i, line_no) {
                        return Some(e);
                    }
                    // 年份不是 4 位却紧跟 `-数字`：官方先把前导整数当整数值，随后 `-xx`
                    // 作为新 token 报 `unexpected token Integer`（列指向 `-`）。
                    let mut nd = i;
                    while matches!(c.get(nd), Some(x) if x.is_ascii_digit()) {
                        nd += 1;
                    }
                    if nd - i != 4
                        && c.get(nd) == Some(&'-')
                        && matches!(c.get(nd + 1), Some(x) if x.is_ascii_digit())
                    {
                        return Some(format!("({line_no}, {}): unexpected token Integer", nd + 1));
                    }
                    if i + 10 > c.len() {
                        i += 1;
                        continue;
                    }
                    let tok: String = c[i..i + 10].iter().collect();
                    if is_bare_date(&tok) {
                        let s = i + 1;
                        let month: u32 = tok[5..7].parse().unwrap_or(0);
                        let day: u32 = tok[8..10].parse().unwrap_or(0);
                        let end = toml_char_token_end(&c, i);
                        let full: String = c[i..end].iter().collect();
                        if month == 0 || month > 12 {
                            return Some(format!(
                                "({line_no}, {s}): parsing time \"{full}\": month out of range"
                            ));
                        }
                        // 日越界按该月实际天数判（`1979-02-30`、`2000-02-30`、`1900-02-29`），
                        // go-toml 交给 time.Parse，文案是 `day out of range`。
                        let year: u32 = tok[..4].parse().unwrap_or(0);
                        if day == 0 || day > toml_days_in_month(year, month) {
                            return Some(format!(
                                "({line_no}, {s}): parsing time \"{full}\": day out of range"
                            ));
                        }
                        match c.get(i + 10) {
                            None => {
                                if depth > 0 {
                                    return Some(format!("({line_no}, {}): missing comma", i + 12));
                                }
                                return Some(format!(
                                    "({line_no}, {}): parsing error: incorrect date/time separation character: ",
                                    i + 11
                                ));
                            }
                            Some(' ') => {
                                if matches!(c.get(i + 11), Some(n) if n.is_ascii_digit()) {
                                    if let Some(e) =
                                        toml_time_tail_error(&c, i + 10, s, line_no, &full)
                                    {
                                        if depth > 0 {
                                            return Some(toml_missing_comma(&e));
                                        }
                                        return Some(e);
                                    }
                                }
                                i += 10;
                                continue;
                            }
                            Some(&n) if n == 'T' || n == 't' => {
                                if let Some(e) = toml_time_tail_error(&c, i + 10, s, line_no, &full)
                                {
                                    if depth > 0 {
                                        return Some(toml_missing_comma(&e));
                                    }
                                    return Some(e);
                                }
                                i = end;
                                continue;
                            }
                            Some(&n) if n == ']' || n == ',' => {
                                if depth > 0 {
                                    return Some(format!("({line_no}, {}): missing comma", i + 11));
                                }
                                return Some(format!(
                                    "({line_no}, {}): parsing error: incorrect date/time separation character: {n}",
                                    i + 11
                                ));
                            }
                            Some(&n) => {
                                if depth > 0 {
                                    return Some(format!("({line_no}, {}): missing comma", i + 11));
                                }
                                return Some(format!(
                                    "({line_no}, {}): parsing error: incorrect date/time separation character: {n}",
                                    i + 11
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    None
}

fn toml_char_at(c: &[char], k: usize) -> String {
    c.get(k).map(|x| x.to_string()).unwrap_or_default()
}

/// 从 `<pos>` 形态的位置串里取列号，改写成官方的 `missing comma`。
fn toml_missing_comma(e: &str) -> String {
    let (line, rest) = e
        .trim_start_matches('(')
        .split_once(", ")
        .unwrap_or(("1", "1"));
    let col = rest.split(')').next().unwrap_or(rest);
    format!("({line}, {col}): missing comma")
}

/// `1979-0`、`1979-05-2` 这类位数不足的 date 前缀，官方报位数错误。
/// `HH:MM:SS` 这类 local time：go-toml v1 先校验结构、再做范围检查，
/// 结构错的列号固定落在值起始，并且不带 `parsing error:` 前缀。
fn toml_local_time_error(c: &[char], i: usize, line_no: usize, depth: usize) -> Option<String> {
    let dig = |k: usize| matches!(c.get(k), Some(x) if x.is_ascii_digit());
    if !(dig(i) && dig(i + 1) && c.get(i + 2) == Some(&':')) {
        return None;
    }
    let s = i + 1;
    let ch = |k: usize| c.get(k).copied();
    let nots = |k: usize| c.get(k).map(|x| x.to_string()).unwrap_or_default();
    let num = |k: usize| c[k] as u32 - '0' as u32;
    let hour = num(i) * 10 + num(i + 1);
    let mut p = i + 3;
    let mut min = 0u32;
    for _ in 0..2 {
        match ch(p) {
            Some(d) if d.is_ascii_digit() => {
                min = min * 10 + (d as u32 - '0' as u32);
                p += 1;
            }
            _ => {
                return Some(format!(
                    "({line_no}, {s}): invalid minute digit in time: {}",
                    nots(p)
                ))
            }
        }
    }
    if ch(p) != Some(':') {
        return Some(format!(
            "({line_no}, {s}): time minute/second separator should be :, not {}",
            nots(p)
        ));
    }
    p += 1;
    let mut sec = 0u32;
    for _ in 0..2 {
        match ch(p) {
            Some(d) if d.is_ascii_digit() => {
                sec = sec * 10 + (d as u32 - '0' as u32);
                p += 1;
            }
            _ => {
                return Some(format!(
                    "({line_no}, {s}): invalid second digit in time: {}",
                    nots(p)
                ))
            }
        }
    }
    if hour > 23 || min > 59 || sec > 59 {
        let unit = if hour > 23 {
            "hour"
        } else if min > 59 {
            "minute"
        } else {
            "second"
        };
        let end = toml_char_token_end(c, i);
        let full: String = c[i..end].iter().collect();
        return Some(format!(
            "({line_no}, {s}): parsing time \"{full}\": {unit} out of range"
        ));
    }
    if ch(p) == Some('.') {
        p += 1;
        if !matches!(ch(p), Some(d) if d.is_ascii_digit()) {
            return Some(format!(
                "({line_no}, {s}): expected at least one digit in time's fraction, not {}",
                nots(p)
            ));
        }
        while matches!(ch(p), Some(d) if d.is_ascii_digit()) {
            p += 1;
        }
    }
    // 形状合法：时间 token 到此结束，紧邻或空白后的残段按官方「值后多余 token」文案。
    let adjacent = matches!(ch(p), Some(x) if x != ' ' && x != '\t');
    let mut q = p;
    if !adjacent {
        while matches!(ch(q), Some(' ') | Some('\t')) {
            q += 1;
        }
    }
    match ch(q) {
        None | Some(']') | Some(',') | Some('#') => None,
        Some('+') | Some('-') => Some(format!("({line_no}, {}): unexpected token Integer", q + 1)),
        Some(_) => {
            if depth > 0 {
                return Some(format!("({line_no}, {}): missing comma", q + 1));
            }
            Some(format!(
                "({line_no}, {}): parsing error: no value can start with {}",
                q + 1,
                nots(q)
            ))
        }
    }
}

fn toml_short_date_error(c: &[char], i: usize, line_no: usize) -> Option<String> {
    let dig = |k: usize| matches!(c.get(k), Some(x) if x.is_ascii_digit());
    let term = |k: usize| {
        matches!(
            c.get(k),
            None | Some(' ') | Some('\t') | Some(',') | Some(']') | Some('#')
        )
    };
    if !(dig(i) && dig(i + 1) && dig(i + 2) && dig(i + 3) && c.get(i + 4) == Some(&'-')) {
        return None;
    }
    let m = i + 5;
    if !dig(m) {
        return None;
    }
    if dig(m + 1) {
        if c.get(m + 2) != Some(&'-') {
            return None;
        }
        let d0 = m + 3;
        if !dig(d0) {
            return None;
        }
        if dig(d0 + 1) || !term(d0 + 1) {
            return None;
        }
        return Some(format!(
            "({line_no}, {}): invalid day digit in date: {}",
            i + 1,
            toml_char_at(c, d0 + 1)
        ));
    }
    if term(m + 1) || (c.get(m + 1) == Some(&'-') && dig(m + 2)) {
        return Some(format!(
            "({line_no}, {}): invalid month digit in date: {}",
            i + 1,
            toml_char_at(c, m + 1)
        ));
    }
    None
}

fn is_bare_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..].iter().all(u8::is_ascii_digit)
}

/// 整数/浮点越界：go-toml 把字面量剥掉下划线与进制前缀后交给 `strconv`，文案形如
/// `(2, 5): strconv.ParseUint: parsing "18446744073709551616": value out of range`。
///
/// 实测（26.11.9）细节：负数走 `ParseInt`（文案里保留 `-`）；非负走 `ParseUint`，
/// 前导 `+` 不被 Go 接受故报 `invalid syntax`；`0x`/`0o`/`0b` 前缀与 `_` 都不进文案；
/// 列号指向字面量首字节（数组里也指向元素本身，不看 `[`）。
fn toml_overflow_go_text(msg: &str, line: usize, line_text: &str, col0: usize) -> Option<String> {
    let is_float = msg.contains("floating-point number overflowed");
    if !is_float && !msg.contains("integer number overflowed") {
        return None;
    }
    let bytes = line_text.as_bytes();
    let mut i = col0.min(bytes.len());
    let mut start = i;
    for _ in 0..2 {
        while i < bytes.len()
            && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'[' || bytes[i] == b'{')
        {
            i += 1;
        }
        start = i;
        if i < bytes.len() {
            break;
        }
    }
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_whitespace() || matches!(c, ',' | ']' | '}' | '#' | '[' | '{') {
            break;
        }
        i += 1;
    }
    let token = &line_text[start..i];
    if token.is_empty() {
        return None;
    }
    let col = start + 1;
    if is_float {
        return Some(format!(
            "({line}, {col}): strconv.ParseFloat: parsing \"{token}\": value out of range"
        ));
    }
    let plain = token.replace('_', "");
    let (neg, body) = match plain.strip_prefix('-') {
        Some(rest) => (true, rest.to_string()),
        None => (false, plain),
    };
    let mut digits = body.as_str();
    for p in ["0x", "0X", "0o", "0O", "0b", "0B"] {
        if let Some(rest) = digits.strip_prefix(p) {
            digits = rest;
            break;
        }
    }
    if neg {
        return Some(format!(
            "({line}, {col}): strconv.ParseInt: parsing \"-{digits}\": value out of range"
        ));
    }
    let reason = if digits.starts_with('+') {
        "invalid syntax"
    } else {
        "value out of range"
    };
    Some(format!(
        "({line}, {col}): strconv.ParseUint: parsing \"{digits}\": {reason}"
    ))
}

fn toml_error_text(e: &toml_edit::TomlError, text: &str) -> String {
    let msg = e.message().to_string();
    let Some(sp) = e.span() else {
        return format!("toml: {msg}");
    };
    let upto = &text[..sp.start.min(text.len())];
    let line = upto.matches('\n').count() + 1;
    let col0 = match upto.rfind('\n') {
        Some(i) => upto.len() - i - 1,
        None => upto.len(),
    };
    let line_text = text.lines().nth(line - 1).unwrap_or("");

    // 数字越界：go-toml 把字面量剥掉下划线与进制前缀后直接交给 `strconv`。
    if let Some(out) = toml_overflow_go_text(&msg, line, line_text, col0) {
        return out;
    }

    // JSON 内容当 toml 解析：官方 `keys cannot contain { character`（列指向 `{`）。
    if msg.contains("invalid key-value pair") {
        if let Some(i) = line_text.find('{') {
            return format!(
                "({line}, {}): parsing error: keys cannot contain {{ character",
                i + 1
            );
        }
    }

    // 裸反斜杠出现在键或表头里：go-toml 的键扫描直接报错，两种文案。
    // 只处理键类错误，避免误伤多行字符串里含 `\` 的行。
    // 用排除法：值类错误（转义/字符串/数字/日期）不在此列，避免误伤多行字符串里的 `\`。
    let value_like = [
        "escape",
        "string",
        "invalid number",
        "float",
        "integer",
        "date",
        "duration",
    ]
    .iter()
    .any(|k| msg.contains(k));
    let key_like = !value_like;
    if let Some(pos) = line_text.find('\\').filter(|_| key_like) {
        let lead = line_text.len() - line_text.trim_start().len();
        let trimmed = line_text.trim_start();
        let eq = line_text.find('=');
        let in_value = matches!(eq, Some(e) if pos > e);
        if !in_value && !trimmed.starts_with('#') {
            if trimmed.starts_with('[') {
                let open = trimmed.chars().take_while(|c| *c == '[').count();
                let close = trimmed.rfind(']');
                let rel = pos.saturating_sub(lead);
                // `\` 落在表头键里（闭合 `]` 之前，或表头本身未闭合）。
                if rel >= open && close.is_none_or(|c| rel < c) {
                    return format!(
                        "({line}, {}): invalid table array key: invalid bare key character: \\",
                        lead + open + 1
                    );
                }
            }
            // 键起始列：行首第一个非空白，或同行表头 `]` 之后的第一个非空白。
            let mut start = lead;
            if trimmed.starts_with('[') {
                if let Some(close) = trimmed.rfind(']') {
                    let after = lead + close + 1;
                    let ws = line_text[after..].len() - line_text[after..].trim_start().len();
                    start = after + ws;
                }
            }
            return format!(
                "({line}, {}): parsing error: keys cannot contain \\ character",
                start + 1
            );
        }
    }

    // 未闭合的数组表 `[[a]`：官方报「期望 `[[`，拿到未闭合的数组表键」。
    if msg.contains("unclosed array table") {
        return format!(
            "({line}, {col0}): was expecting token [[, but got unclosed table array key instead"
        );
    }

    // 未闭合的表头 `[a`：官方把 EOF 当「不是一个完整的表键」，列指向 `[` 之后。
    if msg.contains("unclosed table") {
        let col = line_text.find('[').map(|i| i + 2).unwrap_or(col0);
        return format!(
            "({line}, {col}): unexpected token unclosed table key, was expecting a table key"
        );
    }

    // 内联表被表头再次扩展：官方 `could not re-define exist inline table or its sub-table : a.b`。
    if msg.contains("cannot extend value of type inline table") {
        if let Some(name) = line_text.trim_start().strip_prefix('[') {
            let name = name.trim_end_matches(']').trim();
            return format!(
                "({line}, 2): could not re-define exist inline table or its sub-table : {name}"
            );
        }
    }

    // 空键 `= 1`：官方 `unexpected token =`（列固定 1）；
    // 表头里的空键则按表键语义报（`[]` → 拿到 `]`，`[a.]` → 键意外结束）。
    if msg.contains("unquoted keys cannot be empty") {
        if let Some(rest) = line_text.trim_start().strip_prefix('[') {
            if rest.trim_start().starts_with(']') {
                return format!("({line}, 2): unexpected token \"]\", was expecting a table key");
            }
            return format!("({line}, 2): invalid table array key: unexpected end of key");
        }
        return format!("({line}, 1): unexpected token =");
    }

    // 日期字段越界：官方把值当 `time.Parse` 回显。
    if msg.contains("invalid date") {
        if let Some(eq) = line_text.find('=') {
            let after = &line_text[eq + 1..];
            let spaces = after.len() - after.trim_start().len();
            let v = after.trim();
            let reason = if msg.contains("month") {
                "month out of range"
            } else if msg.contains("day") {
                "day out of range"
            } else {
                "value out of range"
            };
            return format!(
                "({line}, {}): parsing time \"{v}\": {reason}",
                eq + 2 + spaces
            );
        }
    }

    // 未闭合的内联表 `a = {b = 1`：官方 `unterminated inline table`，位置在 EOF 上。
    if msg.contains("unclosed inline table") {
        let (l, col) = toml_eof_line_col(text);
        return format!("({l}, {col}): unterminated inline table");
    }

    // 时间字段越界：官方把值当 `time.Parse` 回显。
    if msg.contains("invalid time") {
        if let Some(eq) = line_text.find('=') {
            let after = &line_text[eq + 1..];
            let spaces = after.len() - after.trim_start().len();
            let v = after.trim();
            let reason = if msg.contains("hour") {
                "hour out of range"
            } else if msg.contains("minute") {
                "minute out of range"
            } else {
                "second out of range"
            };
            return format!(
                "({line}, {}): parsing time \"{v}\": {reason}",
                eq + 2 + spaces
            );
        }
    }

    // 未闭合的单引号字符串 `a = 'abc`：官方 `unclosed string`，列指向引号后第一个字符。
    if msg.contains("invalid literal string") && line_text.matches('\'').count() % 2 == 1 {
        if let Some(i) = line_text.find('\'') {
            return format!("({line}, {}): unclosed string", i + 2);
        }
    }

    // 表头专项：go-toml 对 `[a] x` 报 `keys cannot contain new lines`（列在行尾），
    // 对空表名 `[]` 报 `"]", was expecting a table key`，对 `[a.]` 报
    // `invalid table array key: unexpected end of key`。
    if line_text.trim_start().starts_with('[') {
        if msg.contains("unclosed table") {
            // 交给下面的通用分支（官方同形态，文案已对齐）。
        } else if msg.contains("unquoted keys cannot be empty") {
            let rest = line_text.trim_start().strip_prefix('[').unwrap_or("");
            if rest.trim_start().starts_with(']') {
                return format!("({line}, 2): unexpected token \"]\", was expecting a table key");
            }
            return format!("({line}, 2): invalid table array key: unexpected end of key");
        } else if msg.contains("expected newline") || msg.contains("unexpected key or value") {
            // 表头同行跟键值（`[log] loglevel`）：go-toml 报表头后第一个非空白的列。
            let t = line_text.trim_start();
            let lead = line_text.len() - t.len();
            if let Some(close) = t.find(']') {
                let rest = &t[close + 1..];
                let rest_t = rest.trim_start();
                if !rest_t.is_empty() && !rest_t.starts_with('#') {
                    return format!(
                        "({line}, {}): parsing error: keys cannot contain new lines",
                        lead + close + 1 + (rest.len() - rest_t.len()) + 1
                    );
                }
            }
            return format!(
                "({line}, {}): parsing error: keys cannot contain new lines",
                line_text.len()
            );
        }
    }

    // 值后面还有 token：官方把多余内容当「下一个键/值」继续解析，报
    // `(line, col): unexpected token <Kind>`；字母开头则是 `parsing error: no value can start with x`。
    // toml_edit 对这类输入给两种消息（`expected newline`、「值必须加引号」），都归到这里。
    if msg.contains("expected newline")
        || msg.contains("unexpected key or value")
        || msg.contains("string values must be quoted")
        || msg.contains("expected literal string")
    {
        if let Some(eq) = line_text.find('=') {
            let after = &line_text[eq + 1..];
            let vstart = after.len() - after.trim_start().len();
            let value = &after[vstart..];
            let vend = toml_value_span(value);
            if vend > 0 && vend <= value.len() {
                let rest = &value[vend..];
                let pad = rest.len() - rest.trim_start().len();
                let tail = rest.trim_start();
                if !tail.is_empty() && !tail.starts_with('#') {
                    let at = eq + 1 + vstart + vend + pad;
                    let col = at + 1;
                    let (desc, bump) = toml_misplaced_desc(tail);
                    let col = if bump { col + 1 } else { col };
                    if desc.starts_with("parsing error: ") {
                        return format!("({line}, {col}): {desc}");
                    }
                    return format!("({line}, {col}): unexpected token {desc}");
                }
            }
        }
    }

    // 非法布尔 `a = tru`：官方按「值不能以该字母开头」报。
    if msg.contains("invalid boolean") {
        if let Some(eq) = line_text.find('=') {
            let after = &line_text[eq + 1..];
            let spaces = after.len() - after.trim_start().len();
            if let Some(ch) = after.trim_start().chars().next() {
                return format!(
                    "({line}, {}): no value can start with {ch}",
                    eq + 2 + spaces
                );
            }
        }
    }

    // 未闭合的数组 `a = [1,2`：官方 `unterminated array`，位置在 EOF 上。
    if msg.contains("unclosed array") {
        let (l, col) = toml_eof_line_col(text);
        return format!("({l}, {col}): unterminated array");
    }

    // 未闭合的多行基本字符串 `"""abc`：官方同样报 `unclosed string`。
    // 单行即 EOF 时列指向三引号后第一个字符；跨行吞到文件尾时按 span 位置（`(3, 0)`）。
    if msg.contains("invalid multi-line basic string") {
        if let Some(pos) = text.find("\"\"\"") {
            let before = &text[..pos];
            let l = before.matches('\n').count() + 1;
            let c = before
                .rfind('\n')
                .map(|i| before.len() - i - 1)
                .unwrap_or(before.len());
            return format!("({l}, {}): unclosed string", c + 4);
        }
    }

    // 未闭合的双引号：行后还有换行时官方报「未转义控制字符 U+000A」（列指向引号后第一个
    // 字符）；直接 EOF 才报 `unclosed string`。
    if msg.contains("invalid basic string") && line_text.matches('"').count() % 2 == 1 {
        if let Some(i) = line_text.find('"') {
            let has_newline = text.ends_with('\n') || line < text.lines().count();
            if has_newline {
                return format!("({line}, {}): unescaped control character U+000A", i + 2);
            }
            return format!("({line}, {}): unclosed string", i + 2);
        }
    }

    // 缺等号：toml_edit「key with no value, expected `=`」→ 官方
    // `(2, 10): was expecting token =, but got keys cannot contain new lines instead`。
    // 官方列号是 1-based，且指向键后第一个 token（toml_edit span 起点即该 token，col0+1）。
    // 键后还有别的 token（`a b = 1`）时官方回显该 token；纯行尾（只有键名）才报 new lines。
    if msg.contains("key with no value") || msg.contains("was expecting token =") {
        // 表头同行跟键值但缺 `=`：go-toml 报表头后第一个非空白的列。
        let t = line_text.trim_start();
        if t.starts_with('[') {
            if let Some(close) = t.find(']') {
                let rest = &t[close + 1..];
                let rest_t = rest.trim_start();
                if !rest_t.is_empty() && !rest_t.starts_with('#') {
                    let lead = line_text.len() - t.len();
                    let ws = rest.len() - rest_t.len();
                    return format!(
                        "({line}, {}): parsing error: keys cannot contain new lines",
                        lead + close + 1 + ws + 1
                    );
                }
            }
        }
        // 官方把「键后缺 `=`」的后续内容继续当键解析，回显分四种：
        // `{` → `keys cannot contain { character`；`[` → `"["`；
        // 键后 token 之后仍有内容（空白/注释/别的 token）→ `%q(token)`；
        // token 就是行尾 → `keys cannot contain new lines`；整行只有键名 → `(line, 1) parsing error: …`。
        if let Some((tok, start, end)) = toml_second_token(line_text) {
            let col = start + 1;
            if tok.starts_with('{') {
                return format!(
                    "({line}, {col}): was expecting token =, but got keys cannot contain {{ character instead"
                );
            }
            if tok.starts_with('[') {
                return format!("({line}, {col}): was expecting token =, but got \"[\" instead");
            }
            if end < line_text.len() {
                return format!(
                    "({line}, {col}): was expecting token =, but got \"{}\" instead",
                    crate::app::dnsconf::go_quote(tok)
                );
            }
            return format!(
                "({line}, {col}): was expecting token =, but got keys cannot contain new lines instead"
            );
        }
        return format!("({line}, 1): parsing error: keys cannot contain new lines");
    }

    // t2 重复键：toml_edit「duplicate key」→ 官方
    // `(3, 1): The following key was defined twice: log.loglevel`（回显全限定键，列固定 1）。
    if msg.contains("duplicate key") {
        // 重复的表头 `[a] ... [a]`：官方 `duplicated tables`，列指向 `[` 之后。
        if line_text.trim_start().starts_with('[') {
            let col = line_text.find('[').map(|i| i + 2).unwrap_or(1);
            return format!("({line}, {col}): duplicated tables");
        }
        let key = line_text
            .split_once('=')
            .map(|(k, _)| k.trim().trim_matches('"').trim())
            .unwrap_or("");
        let mut table = String::new();
        for prev in text.lines().take(line - 1) {
            let t = prev.trim();
            if let Some(inner) = t.strip_prefix('[').map(|s| s.trim_start_matches('[')) {
                let inner = inner.trim_end_matches(']').trim();
                if !inner.is_empty() {
                    table = inner.to_string();
                }
            }
        }
        let qualified = if table.is_empty() {
            key.to_string()
        } else {
            format!("{table}.{key}")
        };
        return format!("({line}, 1): The following key was defined twice: {qualified}");
    }

    // 缺值（`l = `）：官方 `(下一行, 1): expecting a value`。
    if msg.contains("string values must be quoted") {
        if let Some(eq) = line_text.find('=') {
            let tail = line_text[eq + 1..].trim();
            if tail.is_empty() || tail.starts_with('#') {
                // 末尾没有换行的最后一行：官方在本行行尾之后报（`(1, 6): expecting a value`）。
                if !text.ends_with('\n') && line == text.lines().count() {
                    return format!("({line}, {}): expecting a value", line_text.len() + 1);
                }
                return format!("({}, 1): expecting a value", line + 1);
            }
        }
    }

    // t4 非法裸值：toml_edit「string values must be quoted, expected literal string」→ 官方
    // `(3, 10): parsing error: no value can start with a`（指向值里首个非法字母，列 1-based）。
    if msg.contains("string values must be quoted") || msg.contains("expected literal string") {
        if let Some(eq) = line_text.find('=') {
            let value_part = &line_text[eq + 1..];
            let vstart = value_part.len() - value_part.trim_start().len();
            let token: String = value_part[vstart..]
                .trim_start()
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '#')
                .collect();
            // 官方按值里首个「不能开启值」的字符报；非法字节已被替换成 U+FFFD，同样命中。
            if let Some((rel, ch)) = token
                .chars()
                .enumerate()
                .find(|(_, c)| c.is_ascii_alphabetic() || !c.is_ascii())
            {
                let col1 = eq + 1 + vstart + rel + 1;
                // 值开头就非法（`a = abc`）不带前缀；数字等合法前缀之后再冒出非法字符
                // （`port = 12abc`）官方带 `parsing error: `。
                let prefix = if rel == 0 { "" } else { "parsing error: " };
                return format!("({line}, {col1}): {prefix}no value can start with {ch}");
            }
        }
    }

    // 通用兜底：保留 toml_edit 原始消息与 0-based 列（形态已压成单行）。
    format!("({line}, {col0}): {msg}")
}

/// 官方 YAML/TOML 走「先解到 `map[string]interface{}`，再 `json.Marshal`」：
/// Go 序列化 map 时键按字节序重排，因此转换后的 JSON 文本里**每一层对象**都是字母序。
/// 这一步决定 `-dump` 中 `json.RawMessage` 子树（settings / rules …）的键序。
fn sort_keys_deep(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                out.insert(k.clone(), sort_keys_deep(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_keys_deep).collect()),
        other => other.clone(),
    }
}

/// go-toml 允许「dotted key 先隐式建表，后续再显式写同名表头」（`a.b = 1` 后 `[a]`
/// 是合法的空表声明）；toml_edit 判重复。仅当该表头之后没有任何内容时，
/// 去掉这个尾部表头再解析一次。
fn toml_drop_trailing_dotted_header(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let idx = lines.iter().rposition(|l| !l.trim().is_empty())?;
    let hdr = lines[idx].trim();
    if !(hdr.starts_with('[') && hdr.ends_with(']') && !hdr.starts_with("[[")) {
        return None;
    }
    let name = hdr
        .strip_prefix('[')
        .unwrap_or(hdr)
        .strip_suffix(']')
        .unwrap_or(hdr)
        .trim();
    if name.is_empty() {
        return None;
    }
    let prefix = format!("{name}.");
    let dotted = lines[..idx]
        .iter()
        .any(|l| l.trim_start().starts_with(&prefix) && l.contains('='));
    if !dotted {
        return None;
    }
    let mut out: Vec<&str> = lines[..idx].to_vec();
    out.extend(lines[idx + 1..].iter());
    Some(format!("{}\n", out.join("\n")))
}

/// 跳过从 `i` 起的一个 TOML 字符串（基本/字面量/多行），返回其后的字节位置。
fn toml_skip_string(b: &[u8], i: usize) -> usize {
    let triple = |q: u8| i + 2 < b.len() && b[i] == q && b[i + 1] == q && b[i + 2] == q;
    if triple(b'"') || triple(b'\'') {
        let q = b[i];
        let mut j = i + 3;
        while j + 2 < b.len() {
            if b[j] == q && b[j + 1] == q && b[j + 2] == q {
                return j + 3;
            }
            if q == b'"' && b[j] == b'\\' {
                j += 2;
                continue;
            }
            j += 1;
        }
        return b.len();
    }
    if b[i] == b'"' {
        let mut j = i + 1;
        while j < b.len() {
            match b[j] {
                b'\\' => j += 2,
                b'"' => return j + 1,
                _ => j += 1,
            }
        }
        return b.len();
    }
    if b[i] == b'\'' {
        let mut j = i + 1;
        while j < b.len() && b[j] != b'\'' {
            j += 1;
        }
        return (j + 1).min(b.len());
    }
    i + 1
}

/// 文本中所有内联表 `{ ... }` 的区间（按 `{` 位置），字符串与注释里的括号不算。
fn toml_inline_table_spans(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' | b'\'' => i = toml_skip_string(b, i),
            b'{' => {
                stack.push(i);
                i += 1;
            }
            b'}' => {
                if let Some(o) = stack.pop() {
                    out.push((o, i));
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// 把一段内联表内容按顶层逗号切成条目（`= `/`{`/`[` 与字符串内的逗号不切），返回条目区间。
fn toml_split_inline_entries(inner: &str) -> Vec<(usize, usize)> {
    let b = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut start = 0;
    let mut depth = 0i32;
    while i < b.len() {
        match b[i] {
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' | b'\'' => i = toml_skip_string(b, i),
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b',' if depth == 0 => {
                out.push((start, i));
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < b.len() {
        out.push((start, b.len()));
    }
    out.retain(|(s, e)| !inner[*s..*e].trim().is_empty());
    out
}

/// 取一个 `key = value` 条目的键（去掉引号与首尾空白），取不到返回 None。
fn toml_inline_entry_key(entry: &str) -> Option<String> {
    let b = entry.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' | b'\'' => {
                let nxt = toml_skip_string(b, i);
                if nxt > b.len() {
                    return None;
                }
                i = nxt;
            }
            b'=' => {
                let k = entry[..i].trim();
                let k = k.trim_matches('"').trim_matches('\'').trim();
                return if k.is_empty() {
                    None
                } else {
                    Some(k.to_string())
                };
            }
            _ => i += 1,
        }
    }
    None
}

/// go-toml v1 的内联表重复键取「后者覆盖」，toml_edit 直接报 duplicate key。
/// 解析报重复键时把每层内联表里非最后出现的同键条目删掉，再交给上层重试。
/// 只动 `{}` 内部，跨行/顶层重复键仍按官方报错。
fn toml_dedupe_inline_table_keys(text: &str) -> Option<String> {
    let mut cur = text.to_string();
    let mut changed = false;
    for _ in 0..8 {
        let mut cand = toml_inline_table_spans(&cur);
        cand.sort_by_key(|(o, c)| c - o);
        let mut edited: Option<(usize, usize, String)> = None;
        for (o, c) in cand {
            let inner = &cur[o + 1..c];
            let entries = toml_split_inline_entries(inner);
            if entries.len() < 2 {
                continue;
            }
            let keys: Vec<Option<String>> = entries
                .iter()
                .map(|(s, e)| toml_inline_entry_key(&inner[*s..*e]))
                .collect();
            let mut last: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
            for (i, k) in keys.iter().enumerate() {
                if let Some(k) = k {
                    last.insert(k.as_str(), i);
                }
            }
            let mut keep: Vec<&str> = Vec::new();
            let mut dropped = false;
            for (i, (s, e)) in entries.iter().enumerate() {
                let keep_it = match &keys[i] {
                    Some(k) => last.get(k.as_str()) == Some(&i),
                    None => true,
                };
                if keep_it {
                    keep.push(inner[*s..*e].trim());
                } else {
                    dropped = true;
                }
            }
            if dropped {
                edited = Some((o + 1, c, format!(" {} ", keep.join(", "))));
                break;
            }
        }
        match edited {
            Some((s, e, ni)) => {
                cur = format!("{}{}{}", &cur[..s], ni, &cur[e..]);
                changed = true;
            }
            None => break,
        }
    }
    if changed {
        Some(cur)
    } else {
        None
    }
}

/// go-toml v1 的字符串转义报错：非法转义、\x/\u 位数不足、行尾反斜杠未闭合。
/// 列号统一落在字符串内容起始（开引号后一位）。
fn toml_string_escape_error(text: &str) -> Option<String> {
    let c: Vec<char> = text.chars().collect();
    let mut line_no = 1usize;
    let mut i = 0usize;
    while i < c.len() {
        let x = c[i];
        if x == '\n' {
            line_no += 1;
            i += 1;
            continue;
        }
        if x == '#' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if x == '\'' {
            let triple = i + 2 < c.len() && c[i + 1] == '\'' && c[i + 2] == '\'';
            if triple {
                let mut j = i + 3;
                while j < c.len() {
                    if c[j] == '\'' && j + 2 < c.len() && c[j + 1] == '\'' && c[j + 2] == '\'' {
                        j += 3;
                        break;
                    }
                    if c[j] == '\n' {
                        line_no += 1;
                    }
                    j += 1;
                }
                i = j;
            } else {
                let mut j = i + 1;
                while j < c.len() && c[j] != '\'' && c[j] != '\n' {
                    j += 1;
                }
                i = if j < c.len() && c[j] == '\'' {
                    j + 1
                } else {
                    j
                };
            }
            continue;
        }
        if x == '"' {
            let triple = i + 2 < c.len() && c[i + 1] == '"' && c[i + 2] == '"';
            let content = if triple { i + 3 } else { i + 1 };
            let mut ls = i;
            while ls > 0 && c[ls - 1] != '\n' {
                ls -= 1;
            }
            let content_col = content - ls + 1;
            let start_line = line_no;
            let mut cur = line_no;
            let mut j = content;
            loop {
                if j >= c.len() {
                    if triple {
                        return Some(format!("({start_line}, {content_col}): unclosed string"));
                    }
                    return None;
                }
                if c[j] == '\n' && triple {
                    cur += 1;
                    j += 1;
                    continue;
                }
                if c[j] == '\n' && !triple {
                    let bare = j > content && c[j - 1] == '\\' && !(j >= 2 && c[j - 2] == '\\');
                    if bare {
                        return Some(format!("({line_no}, {content_col}): unclosed string"));
                    }
                    // 单行字符串跨行：官方按裸换行字符报控制字符。
                    return Some(format!(
                        "({line_no}, {content_col}): unescaped control character U+000A"
                    ));
                }
                if c[j] == '\\' {
                    let n1 = c.get(j + 1).copied();
                    match n1 {
                        Some('\n') => {
                            if triple {
                                line_no += 1;
                                cur += 1;
                                j += 2;
                                continue;
                            }
                            return Some(format!("({line_no}, {content_col}): unclosed string"));
                        }
                        Some('b' | 't' | 'n' | 'f' | 'r' | '"' | '\\') => {
                            j += 2;
                            continue;
                        }
                        Some('x') => {
                            let ok = matches!(c.get(j + 2), Some(d) if d.is_ascii_hexdigit())
                                && matches!(c.get(j + 3), Some(d) if d.is_ascii_hexdigit());
                            if !ok {
                                return Some(format!(
                                    "({line_no}, {content_col}): invalid escape sequence: \\x"
                                ));
                            }
                            j += 4;
                            continue;
                        }
                        Some(u) if u == 'u' || u == 'U' => {
                            let need = if u == 'u' { 4 } else { 8 };
                            let mut k = j + 2;
                            let mut n = 0usize;
                            while n < need && k < c.len() && c[k].is_ascii_hexdigit() {
                                k += 1;
                                n += 1;
                            }
                            if n < need {
                                if k >= c.len() || c[k] == '\n' {
                                    return Some(format!(
                                        "({line_no}, {content_col}): unfinished unicode escape"
                                    ));
                                }
                                let hex: String = c[j + 2..k].iter().collect();
                                let val = u32::from_str_radix(&hex, 16).unwrap_or(0);
                                if val < 0x20 || val == 0x7f {
                                    return Some(format!(
                                        "({line_no}, {content_col}): unescaped control character U+{val:04X}"
                                    ));
                                }
                                return Some(format!(
                                    "({line_no}, {content_col}): unfinished unicode escape"
                                ));
                            }
                            j = k;
                            continue;
                        }
                        None => {
                            return Some(format!("({start_line}, {content_col}): unclosed string"));
                        }
                        Some(ch) => {
                            // 多行字符串里非首行的非法转义：go-toml 固定报首行下一行的行首。
                            if triple && cur > start_line {
                                return Some(format!(
                                    "({}, 1): invalid escape sequence: \\{ch}",
                                    start_line + 1
                                ));
                            }
                            return Some(format!(
                                "({cur}, {content_col}): invalid escape sequence: \\{ch}"
                            ));
                        }
                    }
                }
                if triple {
                    if c[j] == '"' && j + 2 < c.len() && c[j + 1] == '"' && c[j + 2] == '"' {
                        j += 3;
                        break;
                    }
                } else if c[j] == '"' {
                    j += 1;
                    break;
                }
                let cu = c[j] as u32;
                if cu == 0x7f || (cu < 0x20 && c[j] != '\t' && !(triple && c[j] == '\n')) {
                    return Some(format!(
                        "({line_no}, {content_col}): unescaped control character U+{cu:04X}"
                    ));
                }
                if c[j] == '\n' {
                    line_no += 1;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    None
}
/// 把字符串字面量抹成等长 `x`、注释抹成空白（保留换行），便于做纯结构扫描。
fn toml_mask_literals(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    // 字符串内容用 'x' 填充：结构扫描里既不是空白也不算语法符号。
    let fill = |out: &mut String, ch: char| out.push(if ch == '\n' { '\n' } else { 'x' });
    while i < c.len() {
        let x = c[i];
        if x == '#' {
            while i < c.len() && c[i] != '\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if x == '"' || x == '\'' {
            let triple = i + 2 < c.len() && c[i + 1] == x && c[i + 2] == x;
            if triple {
                out.push_str("xxx");
                i += 3;
                while i < c.len() {
                    if c[i] == '\\' && x == '"' && i + 1 < c.len() {
                        out.push_str("xx");
                        i += 2;
                        continue;
                    }
                    if c[i] == x && i + 2 < c.len() && c[i + 1] == x && c[i + 2] == x {
                        out.push_str("xxx");
                        i += 3;
                        break;
                    }
                    fill(&mut out, c[i]);
                    i += 1;
                }
            } else {
                out.push('x');
                i += 1;
                while i < c.len() {
                    if c[i] == '\\' && x == '"' && i + 1 < c.len() {
                        out.push_str("xx");
                        i += 2;
                        continue;
                    }
                    if c[i] == x {
                        out.push('x');
                        i += 1;
                        break;
                    }
                    fill(&mut out, c[i]);
                    i += 1;
                }
            }
            continue;
        }
        out.push(x);
        i += 1;
    }
    out
}

/// go-toml v1 的表头键与逗号结构报错：空表头键、连续点、数组空元素、内联表尾逗号。
fn toml_structure_error(text: &str) -> Option<String> {
    let masked = toml_mask_literals(text);
    let orig: Vec<char> = text.chars().collect();
    let m: Vec<char> = masked.chars().collect();
    let mut stack: Vec<(char, bool)> = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    let mut taken: Vec<String> = Vec::new();
    let mut line_no = 1usize;
    let mut i = 0usize;
    // 表头键规范化：去空白、去引号、按点分段拼接。
    let key_name = |raw: &str| -> String {
        raw.split('.')
            .map(|seg| {
                let t = seg.trim();
                let t = t.trim_matches(['"', '\'']);
                t.to_string()
            })
            .filter(|seg| !seg.is_empty())
            .collect::<Vec<_>>()
            .join(".")
    };
    while i < m.len() {
        match m[i] {
            '\n' => {
                line_no += 1;
                i += 1;
            }
            '[' => {
                let mut k = i;
                while k > 0 && m[k - 1] != '\n' {
                    k -= 1;
                }
                let line_start = m[k..i].iter().all(|x| x.is_whitespace());
                let col = i - k + 1;
                if stack.is_empty() && line_start {
                    let dbl = i + 1 < m.len() && m[i + 1] == '[';
                    let start = if dbl { i + 2 } else { i + 1 };
                    let mut j = start;
                    let mut end: Option<usize> = None;
                    while j < m.len() {
                        if m[j] == '\n' {
                            break;
                        }
                        if dbl {
                            if m[j] == ']' && j + 1 < m.len() && m[j + 1] == ']' {
                                end = Some(j);
                                break;
                            }
                        } else if m[j] == ']' {
                            end = Some(j);
                            break;
                        }
                        j += 1;
                    }
                    let Some(e) = end else {
                        stack.push((']', true));
                        i += 1;
                        continue;
                    };
                    let raw: String = orig[start..e].iter().collect();
                    let t = raw.trim();
                    if raw.is_empty() {
                        // `[]` / `[[]]` 交 toml_edit（官方措辞为 unexpected token "]"）。
                    } else if t.is_empty() {
                        return Some(format!(
                            "({line_no}, {}): invalid table array key: empty key",
                            col + 1
                        ));
                    } else if !raw.contains(['"', '\'']) && raw.contains("..") {
                        return Some(format!(
                            "({line_no}, {}): invalid table array key: expecting key part after dot",
                            col + 1
                        ));
                    } else {
                        let name = key_name(&raw);
                        if dbl {
                            if plain.contains(&name) || taken.contains(&name) {
                                return Some(format!(
                                    "({line_no}, {}): key \"{name}\" is already assigned and not of type table array",
                                    start - k + 1
                                ));
                            }
                        } else {
                            plain.push(name);
                        }
                    }
                    i = e + if dbl { 2 } else { 1 };
                    continue;
                }
                stack.push((']', false));
                i += 1;
            }
            ']' | '}' => {
                if let Some((kind, _)) = stack.last() {
                    if (*kind == ']' && m[i] == ']') || (*kind == '}' && m[i] == '}') {
                        stack.pop();
                    }
                }
                i += 1;
            }
            '{' => {
                stack.push(('}', false));
                i += 1;
            }
            d if stack.is_empty() && (d.is_ascii_alphabetic() || d == '_') && {
                let mut k = i;
                while k > 0 && m[k - 1] != '\n' {
                    k -= 1;
                }
                m[k..i].iter().all(|x| x.is_whitespace())
            } =>
            {
                let mut j = i;
                while j < m.len() && (m[j].is_ascii_alphanumeric() || m[j] == '_' || m[j] == '-') {
                    j += 1;
                }
                let name: String = m[i..j].iter().collect();
                let mut e = j;
                while e < m.len() && (m[e] == ' ' || m[e] == '\t') {
                    e += 1;
                }
                if e < m.len() && m[e] == '=' && m.get(e + 1) != Some(&'=') {
                    taken.push(name);
                }
                i = j;
            }
            ',' => {
                let mut k = i;
                let prev = loop {
                    if k == 0 {
                        break None;
                    }
                    k -= 1;
                    if !m[k].is_whitespace() {
                        break Some(m[k]);
                    }
                };
                let mut j = i + 1;
                let next = loop {
                    if j >= m.len() {
                        break None;
                    }
                    if !m[j].is_whitespace() {
                        break Some(m[j]);
                    }
                    j += 1;
                };
                if let Some((kind, is_hdr)) = stack.last().copied() {
                    if !is_hdr {
                        if kind == '}' {
                            if prev == Some('{') {
                                return Some(format!(
                                    "({line_no}, {}): unexpected token type in inline table: keys cannot contain , character",
                                    i + 1
                                ));
                            }
                            if next == Some('}') {
                                return Some(format!(
                                    "({line_no}, {}): trailing comma at the end of inline table",
                                    i + 1
                                ));
                            }
                        } else if prev == Some('[') || prev == Some(',') {
                            return Some("unhandled token: \",\"".to_string());
                        }
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// go-toml v1 跳过表头键开头的单个点（`[.a]` 等价 `[a]`）；把点换成空格保持列号。
fn toml_leading_dot_header_fix(text: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::new();
    let mut rest = text;
    loop {
        let (line, tail) = match rest.find('\n') {
            Some(p) => (&rest[..p], Some(&rest[p + 1..])),
            None => (rest, None),
        };
        let c: Vec<char> = line.chars().collect();
        let mut p = 0usize;
        while p < c.len() && (c[p] == ' ' || c[p] == '\t') {
            p += 1;
        }
        let mut fixed: Option<String> = None;
        if p < c.len() && c[p] == '[' {
            let d = p + 1 < c.len() && c[p + 1] == '[';
            let k = if d { p + 2 } else { p + 1 };
            if k < c.len()
                && c[k] == '.'
                && matches!(c.get(k + 1), Some(n) if *n != '.' && !n.is_whitespace() && *n != ']')
            {
                let mut v = c.clone();
                v[k] = ' ';
                changed = true;
                fixed = Some(v.into_iter().collect());
            }
        }
        out.push_str(&fixed.unwrap_or_else(|| line.to_string()));
        match tail {
            Some(t) => {
                out.push('\n');
                rest = t;
            }
            None => break,
        }
    }
    if changed {
        Some(out)
    } else {
        None
    }
}
/// go-toml v1 的浮点词法：点不能开头/结尾，指数至少要一位数字，
/// 大写 `Inf`/`NaN` 不算值（按「无法开始新值」处理）。
fn toml_float_lex_error(text: &str) -> Option<String> {
    let mut ml: Option<char> = None;
    for (idx, raw) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let mut rest = raw;
        if let Some(q) = ml {
            let delim = if q == '"' { "\"\"\"" } else { "'''" };
            match rest.find(delim) {
                Some(b) => {
                    rest = &rest[b + 3..];
                    ml = None;
                }
                None => continue,
            }
        }
        if rest.matches("\"\"\"").count() % 2 == 1 {
            ml = Some('"');
        } else if rest.matches("'''").count() % 2 == 1 {
            ml = Some('\'');
        }
        let c: Vec<char> = rest.chars().collect();
        let at_value = |k: usize| -> bool {
            let mut k = k;
            while k > 0 && matches!(c[k - 1], ' ' | '\t') {
                k -= 1;
            }
            k == 0 || matches!(c[k - 1], '=' | '[' | ',')
        };
        let mut i = 0usize;
        let mut quote: Option<char> = None;
        while i < c.len() {
            let x = c[i];
            if let Some(q) = quote {
                if q == '"' && x == '\\' {
                    i += 2;
                    continue;
                }
                if x == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match x {
                '"' | '\'' => {
                    quote = Some(x);
                    i += 1;
                }
                '#' => break,
                '.' if at_value(i) && matches!(c.get(i + 1), Some(d) if d.is_ascii_digit()) => {
                    return Some(format!(
                        "({line_no}, {}): cannot start float with a dot",
                        i + 1
                    ))
                }
                'I' | 'N'
                    if at_value(i)
                        && matches!(c.get(i + 1), Some(d) if d.is_ascii_alphanumeric()) =>
                {
                    return Some(format!(
                        "({line_no}, {}): no value can start with {x}",
                        i + 1
                    ))
                }
                d if (d.is_ascii_digit()
                    || ((d == '+' || d == '-')
                        && matches!(c.get(i + 1), Some(n) if n.is_ascii_digit())))
                    && at_value(i) =>
                {
                    let mut j = i;
                    if matches!(c[j], '+' | '-') {
                        j += 1;
                    }
                    while j < c.len()
                        && (c[j].is_ascii_alphanumeric() || matches!(c[j], '.' | '_' | '+' | '-'))
                    {
                        j += 1;
                    }
                    let tok: String = c[i..j].iter().collect();
                    if tok.ends_with('.') {
                        return Some(format!(
                            "({line_no}, {}): float cannot end with a dot",
                            i + 1
                        ));
                    }
                    if let Some(pos) = tok.find(['e', 'E']) {
                        let exp = tok[pos + 1..].trim_start_matches(['+', '-']);
                        if exp.is_empty() || !exp.chars().all(|x| x.is_ascii_digit() || x == '_') {
                            return Some(format!(
                                "({line_no}, {}): strconv.ParseFloat: parsing \"{tok}\": invalid syntax",
                                i + 1
                            ));
                        }
                    }
                    i = j;
                }
                _ => i += 1,
            }
        }
    }
    None
}

/// 从 `i` 起跳过一个 TOML 字符串（同一行内），返回（结束位置, 是否闭合）。
fn toml_quote_span(c: &[char], i: usize) -> (usize, bool) {
    let q = c[i];
    if i + 2 < c.len() && c[i + 1] == q && c[i + 2] == q {
        let mut j = i + 3;
        while j + 2 < c.len() {
            if c[j] == '\\' && q == '"' {
                j += 2;
                continue;
            }
            if c[j] == q && c[j + 1] == q && c[j + 2] == q {
                return (j + 3, true);
            }
            j += 1;
        }
        return (c.len(), false);
    }
    let mut j = i + 1;
    while j < c.len() {
        if c[j] == '\\' && q == '"' {
            j += 2;
            continue;
        }
        if c[j] == q {
            return (j + 1, true);
        }
        j += 1;
    }
    (c.len(), false)
}

/// 文件末尾（EOF）的行列，官方对「未闭合数组/内联表」就报在 EOF 上。
fn toml_eof_line_col(text: &str) -> (usize, usize) {
    let line = text.matches('\n').count() + 1;
    let tail = text.rsplit('\n').next().unwrap_or("");
    (line, tail.chars().count() + 1)
}

/// go-toml v1 对「值位置上不能开始新值的字符」有各自的措辞：
/// `no value can start with X`、`cannot start float with a dot`、
/// `unhandled token: "X"`、`cannot have multiple equals for the same key`，
/// 数组/内联表内缺逗号则是 `missing comma` / `comma expected between fields in inline table`。
/// toml_edit 一律给「值必须加引号」之类通用消息且坐标落在别的字符上，这里按官方口径先行扫描。
/// 遇到拿不准的形态（前导正负号、数组内多余逗号、顶层多余 token）直接放手交给后续逻辑。
fn toml_value_start_error(text: &str) -> Option<String> {
    #[derive(Clone, Copy, PartialEq)]
    enum Frame {
        Top,
        Arr,
        Tbl,
    }
    #[derive(Clone, Copy, PartialEq)]
    enum St {
        Key,
        Val,
        After,
    }
    let mut stack: Vec<(Frame, St)> = vec![(Frame::Top, St::Key)];
    let mut ml: Option<char> = None;
    // 内联表里当前键的起始下标（官方报错指向键首而不是闭合符）。
    let mut key_start: Option<usize> = None;
    for (idx, raw) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let mut rest = raw;
        if let Some(q) = ml {
            let delim = if q == '"' { "\"\"\"" } else { "'''" };
            match rest.find(delim) {
                Some(b) => {
                    rest = &rest[b + 3..];
                    ml = None;
                }
                None => continue,
            }
        }
        if rest.matches("\"\"\"").count() % 2 == 1 {
            ml = Some('"');
        } else if rest.matches("'''").count() % 2 == 1 {
            ml = Some('\'');
        }
        if stack.last().map(|f| f.0) == Some(Frame::Top) {
            stack.last_mut().unwrap().1 = St::Key;
            key_start = None;
        } else if stack.last().map(|f| (f.0, f.1)) == Some((Frame::Tbl, St::After)) {
            // 内联表不允许跨行：下一行还有内容时官方报缺逗号；确实是 EOF 则报未闭合。
            let t = rest.trim_start();
            if !t.is_empty() && !t.starts_with('#') {
                return Some(format!(
                    "({line_no}, 1): comma expected between fields in inline table"
                ));
            }
            continue;
        }
        let c: Vec<char> = rest.chars().collect();
        let mut i = 0usize;
        while i < c.len() {
            let x = c[i];
            if x == '#' {
                break;
            }
            if x == '"' || x == '\'' {
                let (j, closed) = toml_quote_span(&c, i);
                let st = stack.last().map(|f| f.1);
                if closed && st == Some(St::Val) {
                    stack.last_mut().unwrap().1 = St::After;
                }
                i = j;
                continue;
            }
            let (frame, st) = *stack.last().unwrap();
            match st {
                St::Key => match x {
                    '=' => {
                        stack.last_mut().unwrap().1 = St::Val;
                        key_start = None;
                        i += 1;
                    }
                    '}' if frame == Frame::Tbl => {
                        let start = key_start.unwrap_or(i);
                        if key_start.is_none() {
                            // 空内联表 `{}` 合法
                            stack.pop();
                            if let Some(f) = stack.last_mut() {
                                if f.1 == St::Val {
                                    f.1 = St::After;
                                }
                            }
                            i += 1;
                        } else {
                            return Some(format!(
                                "({line_no}, {}): unexpected token type in inline table: keys cannot contain }} character",
                                start + 1
                            ));
                        }
                    }
                    ',' if frame == Frame::Tbl => {
                        return Some(format!(
                            "({line_no}, {}): unexpected token type in inline table: keys cannot contain , character",
                            key_start.unwrap_or(i) + 1
                        ));
                    }
                    ' ' | '\t' => i += 1,
                    _ => {
                        if key_start.is_none() && frame == Frame::Tbl {
                            key_start = Some(i);
                        }
                        i += 1;
                    }
                },
                St::Val => match x {
                    ' ' | '\t' => i += 1,
                    '[' => {
                        stack.push((Frame::Arr, St::Val));
                        i += 1;
                    }
                    '{' => {
                        stack.push((Frame::Tbl, St::Key));
                        i += 1;
                    }
                    '.' => {
                        return Some(format!("({line_no}, {}): cannot start float with a dot", i + 1))
                    }
                    '=' => {
                        return Some(format!(
                            "({line_no}, {}): cannot have multiple equals for the same key",
                            i + 1
                        ))
                    }
                    ']' | '}' | ',' if frame == Frame::Top => {
                        return Some(format!("unhandled token: \"{x}\""))
                    }
                    ',' => return None,
                    ']' | '}' => {
                        stack.pop();
                        if let Some(f) = stack.last_mut() {
                            if f.1 == St::Val {
                                f.1 = St::After;
                            }
                        }
                        i += 1;
                    }
                    '0'..='9' => {
                        while i < c.len()
                            && (c[i].is_ascii_alphanumeric()
                                || matches!(c[i], '.' | '_' | '+' | '-' | ':'))
                        {
                            i += 1;
                        }
                        stack.last_mut().unwrap().1 = St::After;
                    }
                    '+' | '-' => return None,
                    _ if x.is_ascii_alphabetic() => {
                        let mut j = i;
                        while j < c.len() && (c[j].is_ascii_alphanumeric() || c[j] == '_') {
                            j += 1;
                        }
                        let tok: String = c[i..j].iter().collect();
                        let mut done = false;
                        for lit in ["true", "false", "inf", "nan"] {
                            let Some(tail) = tok.strip_prefix(lit) else {
                                continue;
                            };
                            done = true;
                            if tail.is_empty() {
                                i = j;
                                stack.last_mut().unwrap().1 = St::After;
                            } else {
                                let rel = lit.chars().count();
                                let ch = c[i + rel];
                                return Some(format!(
                                    "({line_no}, {}): parsing error: no value can start with {ch}",
                                    i + rel + 1
                                ));
                            }
                            break;
                        }
                        if !done {
                            return Some(format!(
                                "({line_no}, {}): no value can start with {x}",
                                i + 1
                            ));
                        }
                    }
                    _ => {
                        return Some(format!("({line_no}, {}): no value can start with {x}", i + 1))
                    }
                },
                St::After => match x {
                    ' ' | '\t' => i += 1,
                    ',' => match frame {
                        Frame::Arr => {
                            stack.last_mut().unwrap().1 = St::Val;
                            i += 1;
                        }
                        Frame::Tbl => {
                            stack.last_mut().unwrap().1 = St::Key;
                            key_start = None;
                            i += 1;
                        }
                        Frame::Top => return None,
                    },
                    ']' if frame == Frame::Arr => {
                        stack.pop();
                        if let Some(f) = stack.last_mut() {
                            if f.1 == St::Val {
                                f.1 = St::After;
                            }
                        }
                        i += 1;
                    }
                    '}' if frame == Frame::Tbl => {
                        stack.pop();
                        if let Some(f) = stack.last_mut() {
                            if f.1 == St::Val {
                                f.1 = St::After;
                            }
                        }
                        i += 1;
                    }
                    '#' => break,
                    _ => match frame {
                        Frame::Arr => {
                            return Some(format!("({line_no}, {}): missing comma", i + 1))
                        }
                        Frame::Tbl => {
                            return Some(format!(
                                "({line_no}, {}): unexpected token type in inline table: no value can start with {x}",
                                i + 1
                            ))
                        }
                        // 顶层多余 token（`unexpected token Integer` / `unexpected token ,`）
                        // 交给既有逻辑，只补标点开头的措辞。
                        Frame::Top => {
                            // 只补官方确实按「无法开始新值」报的那批标点；`[`/`{`/`,` 等
                            // 官方另有措辞（`unexpected token …`），交给既有逻辑。
                            let starter = matches!(
                                x,
                                '@' | '$'
                                    | '%'
                                    | '^'
                                    | '&'
                                    | '*'
                                    | '!'
                                    | '?'
                                    | '~'
                                    | '`'
                                    | '|'
                                    | ';'
                                    | ')'
                                    | '/'
                                    | '<'
                                    | '>'
                                    | '_'
                            );
                            if starter {
                                return Some(format!(
                                    "({line_no}, {}): parsing error: no value can start with {x}",
                                    i + 1
                                ));
                            }
                            return None;
                        }
                    },
                },
            }
        }
    }
    None
}

/// go-toml v1 的数字词法：下划线必须夹在两个该进制数字之间，
/// 进制前缀后必须至少有一位该进制的数字，大写进制字母直接拒绝。
fn toml_number_lex_error(text: &str) -> Option<String> {
    let mut ml: Option<char> = None;
    for (idx, raw) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let mut rest = raw;
        if let Some(q) = ml {
            let delim = if q == '"' { "\"\"\"" } else { "'''" };
            match rest.find(delim) {
                Some(b) => {
                    rest = &rest[b + 3..];
                    ml = None;
                }
                None => continue,
            }
        }
        if rest.matches("\"\"\"").count() % 2 == 1 {
            ml = Some('"');
        } else if rest.matches("'''").count() % 2 == 1 {
            ml = Some('\'');
        }
        let c: Vec<char> = rest.chars().collect();
        let at_value = |k: usize| -> bool {
            let mut k = k;
            while k > 0 && matches!(c[k - 1], ' ' | '\t') {
                k -= 1;
            }
            k == 0 || matches!(c[k - 1], '=' | '[' | ',')
        };
        let mut i = 0usize;
        let mut quote: Option<char> = None;
        while i < c.len() {
            let x = c[i];
            if let Some(q) = quote {
                if q == '"' && x == '\\' {
                    i += 2;
                    continue;
                }
                if x == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match x {
                '"' | '\'' => {
                    quote = Some(x);
                    i += 1;
                }
                '#' => break,
                '_' if at_value(i) && matches!(c.get(i + 1), Some(n) if n.is_ascii_digit()) => {
                    return Some(format!("({line_no}, {}): no value can start with _", i + 1))
                }
                _ => {
                    let signed = (x == '+' || x == '-')
                        && matches!(c.get(i + 1), Some('_'))
                        && matches!(c.get(i + 2), Some(n) if n.is_ascii_digit())
                        && at_value(i);
                    if signed {
                        return Some(format!(
                            "({line_no}, {}): invalid use of _ in number",
                            i + 1
                        ));
                    }
                    let starts_num = (x.is_ascii_digit()
                        || ((x == '+' || x == '-')
                            && matches!(c.get(i + 1), Some(n) if n.is_ascii_digit())))
                        && at_value(i);
                    if !starts_num {
                        i += 1;
                        continue;
                    }
                    let s = i + 1;
                    let mut j = i;
                    if matches!(c[j], '+' | '-') {
                        j += 1;
                    }
                    // 收集成串的字母/数字/下划线
                    while j < c.len() && (c[j].is_ascii_alphanumeric() || c[j] == '_') {
                        j += 1;
                    }
                    let tok: String = c[i..j].iter().collect();
                    let body = tok.trim_start_matches(['+', '-']);
                    let (radix, rest_body) = if body.len() >= 2
                        && body.starts_with('0')
                        && matches!(
                            body.as_bytes()[1] as char,
                            'x' | 'X' | 'o' | 'O' | 'b' | 'B'
                        ) {
                        let letter = body.as_bytes()[1] as char;
                        if letter.is_ascii_uppercase() {
                            return Some(format!(
                                "({line_no}, {s}): unknown number base: {letter}. possible options are x (hex) o (octal) b (binary)"
                            ));
                        }
                        (Some(letter), &body[2..])
                    } else {
                        (None, body)
                    };
                    let is_digit = |ch: char| -> bool {
                        match radix {
                            Some('x') => ch.is_ascii_hexdigit(),
                            Some('o') => ('0'..='7').contains(&ch),
                            Some('b') => ch == '0' || ch == '1',
                            _ => ch.is_ascii_digit(),
                        }
                    };
                    if let Some(r) = radix {
                        let unit = if r == 'x' { "hex" } else { "" };
                        let label = if unit.is_empty() {
                            "number".to_string()
                        } else {
                            format!("{unit} number")
                        };
                        let chars: Vec<char> = rest_body.chars().collect();
                        // 前缀后紧跟下划线：官方先报下划线用法，而不是缺数字。
                        if matches!(chars.first(), Some('_')) {
                            return Some(format!("({line_no}, {s}): invalid use of _ in {label}"));
                        }
                        if !matches!(chars.first(), Some(h) if is_digit(*h)) {
                            return Some(format!(
                                "({line_no}, {s}): number needs at least one digit"
                            ));
                        }
                        for (m, ch) in chars.iter().enumerate() {
                            if *ch == '_' {
                                let ok = matches!(chars.get(m + 1), Some(n) if is_digit(*n));
                                if !ok {
                                    return Some(format!(
                                        "({line_no}, {s}): invalid use of _ in {label}"
                                    ));
                                }
                            } else if !is_digit(*ch) {
                                // 进制数字之后的残段按「值后多余 token」处理
                                let col = i + 2 + m + 1;
                                let msg = if ch.is_ascii_digit() {
                                    format!("({line_no}, {col}): unexpected token Integer")
                                } else {
                                    format!(
                                        "({line_no}, {col}): parsing error: no value can start with {ch}"
                                    )
                                };
                                return Some(msg);
                            }
                        }
                        i = j;
                        continue;
                    }
                    // 十进制：下划线必须夹在两个十进制数字之间
                    let chars: Vec<char> = body.chars().collect();
                    let mut bad = false;
                    for (m, ch) in chars.iter().enumerate() {
                        if *ch == '_' {
                            let ok = m > 0
                                && chars[m - 1].is_ascii_digit()
                                && matches!(chars.get(m + 1), Some(n) if n.is_ascii_digit());
                            if !ok {
                                bad = true;
                                break;
                            }
                        }
                    }
                    if bad {
                        return Some(format!("({line_no}, {s}): invalid use of _ in number"));
                    }
                    i = j;
                }
            }
        }
    }
    None
}

/// 官方 go-toml v1 允许前导零的十进制整数与浮点（`08`、`07.5`、`000e1`），
/// 但长度 ≥3 的零前缀十进制整数直接报 `invalid base`（不带位置信息）。
/// 返回 (错误, 规范化文本)；规范化用空格补位，保持后续列号不变。
fn toml_leading_zero_scan(text: &str) -> (Option<String>, Option<String>) {
    let mut out: Vec<String> = Vec::new();
    let mut changed = false;
    let mut ml: Option<char> = None;
    for raw in text.split('\n') {
        if let Some(q) = ml {
            let delim = if q == '"' { "\"\"\"" } else { "'''" };
            if raw.contains(delim) {
                ml = None;
            }
            out.push(raw.to_string());
            continue;
        }
        if raw.matches("\"\"\"").count() % 2 == 1 {
            ml = Some('"');
        } else if raw.matches("'''").count() % 2 == 1 {
            ml = Some('\'');
        }
        let c: Vec<char> = raw.chars().collect();
        let mut edits: Vec<(usize, usize, String)> = Vec::new();
        let mut i = 0usize;
        let mut quote: Option<char> = None;
        while i < c.len() {
            let x = c[i];
            if let Some(q) = quote {
                if q == '"' && x == '\\' {
                    i += 2;
                    continue;
                }
                if x == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match x {
                '"' | '\'' => {
                    quote = Some(x);
                    i += 1;
                }
                '#' => break,
                d if d.is_ascii_digit()
                    || ((d == '+' || d == '-')
                        && matches!(c.get(i + 1), Some(n) if n.is_ascii_digit())) =>
                {
                    let mut k = i;
                    while k > 0 && matches!(c[k - 1], ' ' | '\t') {
                        k -= 1;
                    }
                    if !(k == 0 || matches!(c[k - 1], '=' | '[' | ',')) {
                        i += 1;
                        continue;
                    }
                    let mut j = i;
                    if matches!(c[j], '+' | '-') {
                        j += 1;
                    }
                    let mut has_dot = false;
                    let mut has_exp = false;
                    while j < c.len() {
                        let y = c[j];
                        if y.is_ascii_digit() || y == '_' {
                            j += 1;
                        } else if y == '.' && !has_dot && !has_exp {
                            has_dot = true;
                            j += 1;
                        } else if (y == 'e' || y == 'E') && !has_exp {
                            has_exp = true;
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    // 日期/时间/进制前缀的组成字符不算独立数字 token。
                    if matches!(
                        c.get(j),
                        Some(':')
                            | Some('-')
                            | Some('x')
                            | Some('X')
                            | Some('o')
                            | Some('O')
                            | Some('b')
                            | Some('B')
                    ) {
                        i = j;
                        continue;
                    }
                    let tok: String = c[i..j].iter().collect();
                    let sign = if tok.starts_with('+') || tok.starts_with('-') {
                        &tok[..1]
                    } else {
                        ""
                    };
                    let body = &tok[sign.len()..];
                    let int_len = body.find(['.', 'e', 'E']).unwrap_or(body.len());
                    let digits: String = body[..int_len].chars().filter(|ch| *ch != '_').collect();
                    if digits.len() >= 2 && digits.starts_with('0') {
                        if digits.len() >= 3 && !has_dot && !has_exp {
                            return (Some("invalid base".to_string()), None);
                        }
                        let trimmed = digits.trim_start_matches('0');
                        let lead = if trimmed.is_empty() { "0" } else { trimmed };
                        let new_tok = format!("{sign}{lead}{}", &body[int_len..]);
                        edits.push((i, j, new_tok));
                    }
                    i = j;
                }
                _ => i += 1,
            }
        }
        if edits.is_empty() {
            out.push(raw.to_string());
            continue;
        }
        changed = true;
        let mut line = c;
        for (s, e, rep) in edits.into_iter().rev() {
            let pad = (e - s).saturating_sub(rep.chars().count());
            let mut fill: Vec<char> = vec![' '; pad];
            fill.extend(rep.chars());
            line.splice(s..e, fill);
        }
        out.push(line.into_iter().collect());
    }
    let fixed = if changed { Some(out.join("\n")) } else { None };
    (None, fixed)
}

/// go-toml v1 允许表头同一行后直接跟键值（`[log] loglevel = "warning"`），
/// toml_edit 拒绝。这里在表头闭合 `]` 之后插入换行，供解析失败时重试。
fn toml_split_header_line(src: &str) -> Option<String> {
    #[derive(PartialEq)]
    enum St {
        None,
        Basic,
        Literal,
        MultiBasic,
        MultiLiteral,
    }
    // 表头起始处的闭合 `]` 位置（考虑带引号的表名）。
    fn header_close(t: &str) -> Option<usize> {
        let cs: Vec<char> = t.chars().collect();
        // `[[a]]` 需要连续两个 `]`。
        let open = cs.iter().take_while(|c| **c == '[').count().clamp(1, 2);
        let mut i = open;
        let mut quote: Option<char> = None;
        while i < cs.len() {
            let ch = cs[i];
            match quote {
                Some(q) => {
                    if ch == '\\' && q == '"' {
                        i += 2;
                        continue;
                    }
                    if ch == q {
                        quote = None;
                    }
                }
                None => match ch {
                    '"' | '\'' => quote = Some(ch),
                    ']' if (0..open).all(|k| cs.get(i + k) == Some(&']')) => {
                        return Some(i + open - 1)
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        None
    }
    // 单行扫描后的跨行状态，用来判断某行是否落在多行字符串里。
    fn next_state(body: &str, mut st: St) -> St {
        let cs: Vec<char> = body.chars().collect();
        let mut i = 0;
        while i < cs.len() {
            match st {
                St::None => match cs[i] {
                    '#' => return St::None,
                    '"' => {
                        if cs.get(i + 1) == Some(&'"') && cs.get(i + 2) == Some(&'"') {
                            st = St::MultiBasic;
                            i += 3;
                            continue;
                        }
                        st = St::Basic;
                        i += 1;
                    }
                    '\'' => {
                        if cs.get(i + 1) == Some(&'\'') && cs.get(i + 2) == Some(&'\'') {
                            st = St::MultiLiteral;
                            i += 3;
                            continue;
                        }
                        st = St::Literal;
                        i += 1;
                    }
                    _ => i += 1,
                },
                St::Basic => match cs[i] {
                    '\\' => i += 2,
                    '"' => {
                        st = St::None;
                        i += 1;
                    }
                    _ => i += 1,
                },
                St::Literal => {
                    if cs[i] == '\'' {
                        st = St::None;
                    }
                    i += 1;
                }
                St::MultiBasic => {
                    if cs[i] == '\\' {
                        i += 2;
                    } else if cs[i] == '"'
                        && cs.get(i + 1) == Some(&'"')
                        && cs.get(i + 2) == Some(&'"')
                    {
                        st = St::None;
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                St::MultiLiteral => {
                    if cs[i] == '\'' && cs.get(i + 1) == Some(&'\'') && cs.get(i + 2) == Some(&'\'')
                    {
                        st = St::None;
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        // 单行字符串不跨行。
        match st {
            St::Basic | St::Literal => St::None,
            other => other,
        }
    }
    let mut out = String::with_capacity(src.len() + 8);
    let mut st = St::None;
    let mut changed = false;
    for line in src.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let mut cut: Option<usize> = None;
        if st == St::None {
            let trimmed = body.trim_start();
            if trimmed.starts_with('[') {
                if let Some(close) = header_close(trimmed) {
                    let rest = &trimmed[close + 1..];
                    let rest_t = rest.trim_start();
                    if !rest_t.is_empty() && !rest_t.starts_with('#') {
                        let lead = body.len() - trimmed.len();
                        cut = Some(lead + close + 1);
                    }
                }
            }
        }
        match cut {
            Some(pos) => {
                changed = true;
                let (head, tail) = body.split_at(pos);
                out.push_str(head);
                out.push('\n');
                out.push_str(tail);
                out.push_str(nl);
                st = next_state(head, st);
                st = next_state(tail, st);
            }
            None => {
                out.push_str(body);
                out.push_str(nl);
                st = next_state(body, st);
            }
        }
    }
    if changed {
        Some(out)
    } else {
        None
    }
}

pub fn toml_to_json(text: &str) -> Result<Value, String> {
    // 官方 `toml.Decode` 前会吃掉开头的 UTF-8 BOM（`\ufeffoutbounds = []` 能正常解析）。
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // 字符串转义：go-toml v1 的措辞与列号与 toml_edit 不同。
    if let Some(e) = toml_string_escape_error(text) {
        return Err(e);
    }
    // 表头键与逗号结构：go-toml v1 的措辞与 toml_edit 不同。
    if let Some(e) = toml_structure_error(text) {
        return Err(e);
    }
    // go-toml v1 跳过表头键开头的单个点（`[.a]` 等价 `[a]`）。
    let dot_fixed = toml_leading_dot_header_fix(text);
    let text = dot_fixed.as_deref().unwrap_or(text);
    // go-toml v1 不认裸 local date（`d = 1979-05-27`），先按官方规则挡掉。
    if let Some(e) = toml_date_error(text) {
        return Err(e);
    }
    // 值位置上的非法起始字符：`no value can start with X`、`missing comma` 等官方措辞。
    if let Some(e) = toml_value_start_error(text) {
        return Err(e);
    }
    // 数字词法：下划线位置、进制前缀的数字位数、大写进制字母。
    if let Some(e) = toml_number_lex_error(text) {
        return Err(e);
    }
    // 浮点词法：点开头/结尾、空指数、大写 Inf/NaN。
    if let Some(e) = toml_float_lex_error(text) {
        return Err(e);
    }
    // 官方宽松接受前导零十进制整数/浮点，长度 ≥3 的零前缀整数报 invalid base。
    let (base_err, fixed_src) = toml_leading_zero_scan(text);
    if let Some(e) = base_err {
        return Err(e);
    }
    let src = fixed_src.as_deref().unwrap_or(text);
    let parsed = src.parse::<toml_edit::DocumentMut>();
    let doc: toml_edit::DocumentMut = match parsed {
        Ok(d) => d,
        Err(e) => {
            if e.message().contains("duplicate key") {
                if let Some(fixed) = toml_drop_trailing_dotted_header(src) {
                    return fixed
                        .parse::<toml_edit::DocumentMut>()
                        .map(|d| sort_keys_deep(&toml_table_to_json(d.as_table())))
                        .map_err(|e: toml_edit::TomlError| toml_error_text(&e, &fixed));
                }
                // 内联表内重复键：官方后者覆盖，这里删掉较早的重复项后重试。
                if let Some(fixed) = toml_dedupe_inline_table_keys(src) {
                    if let Ok(d) = fixed.parse::<toml_edit::DocumentMut>() {
                        return Ok(sort_keys_deep(&toml_table_to_json(d.as_table())));
                    }
                }
            }
            // 表头同行跟键值：go-toml v1 接受，toml_edit 拒绝，拆行后重试。
            if let Some(split) = toml_split_header_line(src) {
                if let Ok(d) = split.parse::<toml_edit::DocumentMut>() {
                    return Ok(sort_keys_deep(&toml_table_to_json(d.as_table())));
                }
            }
            return Err(toml_error_text(&e, src));
        }
    };
    Ok(sort_keys_deep(&toml_table_to_json(doc.as_table())))
}

// ---------------------------------------------------------------- 加载

/// 官方 `core.GetFormat(file)`：按扩展名给出 `json` / `yaml` / `toml` / `protobuf`，
/// 空串表示不支持（`stdin:` 一律按 json）。
/// `-format` 的全局覆盖（官方 `getConfigFormat`）：非 `auto` 时所有输入都按该格式解析，
/// 扩展名不再参与判断；未知取值等同 `auto`。
pub fn format_override() -> Option<&'static str> {
    use crate::util::lockok::LockOk;
    match crate::app::cli::FORMAT_FLAG_ARG.lock_ok().as_str() {
        "json" | "jsonc" => Some("json"),
        "toml" => Some("toml"),
        "yaml" | "yml" => Some("yaml"),
        _ => None,
    }
}

/// 配置实际使用的格式：`-format` 覆盖优先，其次扩展名（`stdin:` 缺省按 json）。
pub fn config_format(path: &str) -> &'static str {
    if let Some(f) = format_override() {
        return f;
    }
    config_format_by_ext(path)
}

/// 纯扩展名口径（`stdin:` → json）。官方 `GetMergedConfig`（`-dump` 与多文件合并）
/// 只按扩展名挑解码器，`-format` 不参与，所以那里必须用这一版。
pub fn config_format_by_ext(path: &str) -> &'static str {
    if path.starts_with("stdin:") {
        "json"
    } else {
        crate::pbjson::format_of(path)
    }
}

/// 读一个配置文件并转成 JSON 文本，返回 `(json_text, format)`。
///
/// 错误只带内层链（官方 `Decode*Config` 的包装）：`failed to read config file > …`、
/// `failed to convert yaml to json > …`、`failed to convert toml to map > …`；
/// 最外层 `failed to decode config: &{Name:… Format:…}` 由调用方补。
pub enum ConfigReadError {
    /// 打开/读取失败（官方 `failed to read config: &{Name:…} > open <path>: …`）
    Open(String),
    /// 格式转换或 JSON 解析失败（官方 `failed to decode config: &{Name:… Format:…} > …` 内层）
    Decode(String),
}

/// 官方 JSON 解码前的文本规范化（批次 314）。
///
/// 官方 `DecodeJSONConfig` 用 `json.NewDecoder` + `json_reader.Reader`（逐字节剥注释）：
/// - 原文**全空白**（含空文件、空 stdin）→ `Decode` 直接 EOF → `failed to read config file > EOF`；
/// - 原文只有注释 → 剥完是空流，官方对空流视为空配置并成功（实测 `-test` 输出 Configuration OK），
///   这里等价成 `{}`；
/// - 其余 → 返回剥完注释的文本，交给 `serde_json` 报语法错（错误文案见下文说明）。
pub fn decode_json_text(text: &str) -> Result<String, String> {
    if text.trim().is_empty() {
        return Err(if strict_json_enabled() {
            "infra/conf/serial: failed to parse remote JSON config > unexpected end of JSON input"
                .to_string()
        } else {
            "infra/conf/serial: failed to read config file > EOF".to_string()
        });
    }
    if strict_json_enabled() {
        // `xray.json.strict=true` 时官方走 `DecodeJSONConfigStrict`：不剥注释、不追求空流容错
        return Ok(repair_lone_surrogates(text).into_owned());
    }
    let stripped = strip_json_comments(text.as_bytes());
    let mut cleaned = String::from_utf8_lossy(&stripped).to_string();
    // 只剩注释（或注释 + 空白）：官方 `json.Decoder` 读到流结束报 `EOF`。
    if cleaned.trim().is_empty() {
        return Err(if strict_json_enabled() {
            "infra/conf/serial: failed to parse remote JSON config > unexpected end of JSON input"
                .to_string()
        } else {
            "infra/conf/serial: failed to read config file > EOF".to_string()
        });
    }
    // BOM：官方 `json_reader.Reader` 把**末尾**的 BOM 吞掉（`{…}\ufeff` 判 OK），但出现在
    // 第一个 token 位置的 BOM 会原样交给 `encoding/json` 报
    // `invalid character '\ufeff' looking for beginning of value`；`at line 1 char N` 里的
    // N 是 BOM 结束处的字节偏移，而「文件只有 BOM」时官方不带 `at line`（offset 为 0）。
    let only_bom = cleaned.trim().trim_matches('\u{feff}').trim().is_empty();
    if only_bom {
        // BOM 后还有内容时 `findOffset(剥后字节, 3)` 能定位到 `line 1 char 3`；
        // 文件只有 BOM（3 字节）时 offset 越界，官方不带位置串。
        let loc = if stripped.len() > 3 {
            " at line 1 char 3"
        } else {
            ""
        };
        return Err(format!(
            "infra/conf/serial: failed to read config file{loc} > \
invalid character '\\ufeff' looking for beginning of value"
        ));
    }
    loop {
        let t = cleaned.trim_end();
        match t.strip_suffix('\u{feff}') {
            Some(rest) => cleaned = rest.to_string(),
            // 不裁尾随空白：官方 `TeeReader` 记录的是完整剥后字节，
            // `findOffset` 的位置串长度按它算（末尾换行会让「闭符是最后一字节」的判定翻面）。
            None => break,
        }
    }
    if cleaned.trim().is_empty() {
        return Err("infra/conf/serial: failed to read config file > EOF".to_string());
    }
    let bom_msg = "invalid character '\\ufeff' looking for beginning of value";
    let head_len = cleaned.len() - cleaned.trim_start().len();
    if cleaned[head_len..].starts_with('\u{feff}') {
        let after = head_len + '\u{feff}'.len_utf8();
        // `at line L char C`：L 是剥注释后文本的行号，C 是**该行内**的字节偏移
        // （注释占掉的整行会推高 L，但不会推高 C）。
        let line = 1 + cleaned[..after].matches('\n').count();
        let col = match cleaned[..after].rfind('\n') {
            Some(i) => after - i - 1,
            None => after,
        };
        return Err(if cleaned[after..].trim().is_empty() {
            format!("infra/conf/serial: failed to read config file > {bom_msg}")
        } else {
            format!(
                "infra/conf/serial: failed to read config file at line {line} char {col} > {bom_msg}"
            )
        });
    }
    Ok(repair_lone_surrogates(&cleaned).into_owned())
}

/// Go `encoding/json` 对**孤代理**（`\ud800` 没有配对低位、或单独一个 `\udc00`）不报错，
/// 而是在解码时替换成 U+FFFD；serde 直接判语法错（`lone leading surrogate in hex escape`）。
/// 这里按官方口径把无效代理位就地改成 `\ufffd`（等长 6 字节，行号/字节偏移不受影响）。
pub fn repair_lone_surrogates(text: &str) -> std::borrow::Cow<'_, str> {
    let b = text.as_bytes();
    let hex4 = |at: usize| -> Option<u32> {
        let s = b.get(at..at + 4)?;
        let mut v = 0u32;
        for &c in s {
            let d = (c as char).to_digit(16)?;
            v = v * 16 + d;
        }
        Some(v)
    };
    let mut out: Option<String> = None;
    let mut in_string = false;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'"' => {
                in_string = !in_string;
                i += 1;
            }
            b'\\' if in_string => {
                if b.get(i + 1) == Some(&b'u') {
                    if let Some(v) = hex4(i + 2) {
                        let (bad, step) = if (0xD800..=0xDBFF).contains(&v) {
                            // 高位代理：后面紧跟 `\uDC00`-`\uDFFF` 才成对。
                            let paired = b.get(i + 6) == Some(&b'\\')
                                && b.get(i + 7) == Some(&b'u')
                                && hex4(i + 8).is_some_and(|lo| (0xDC00..=0xDFFF).contains(&lo));
                            if paired {
                                (false, 12)
                            } else {
                                (true, 6)
                            }
                        } else {
                            ((0xDC00..=0xDFFF).contains(&v), 6)
                        };
                        if bad {
                            let buf = out.get_or_insert_with(|| text.to_string());
                            buf.replace_range(i..i + 6, "\\ufffd");
                        }
                        i += step;
                        continue;
                    }
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    match out {
        Some(s) => std::borrow::Cow::Owned(s),
        None => std::borrow::Cow::Borrowed(text),
    }
}

/// 官方 `serial.UseStrictJSON`（`xray.json.strict` / `XRAY_JSON_STRICT` == `"true"`，精确小写）。
///
/// 只影响 `.json/.jsonc`：`mergeConfigs` 里 `if file.Format == "json" && UseStrictJSON` 换成
/// `DecodeJSONConfigStrict`（`io.ReadAll` + `json.Unmarshal`），YAML/TOML 仍走宽松解码。
pub fn strict_json_enabled() -> bool {
    for name in ["xray.json.strict", "XRAY_JSON_STRICT"] {
        if let Ok(v) = std::env::var(name) {
            return v == "true";
        }
    }
    false
}

/// JSON 语法错误的官方内层前缀：严格模式是 `failed to parse remote JSON config`，
/// 宽松模式是 `failed to read config file`（批次 316）。
pub fn json_error_prefix() -> &'static str {
    if strict_json_enabled() {
        "infra/conf/serial: failed to parse remote JSON config"
    } else {
        "infra/conf/serial: failed to read config file"
    }
}

/// 把任意支持的格式的配置文本转成 JSON 文本（远程配置源先用它做 yaml/toml 转换）。
/// 错误文本与本地路径完全同一套（`failed to convert …`）。
pub fn convert_text_to_json(text: &str, fmt: &str) -> Result<String, ConfigReadError> {
    match fmt {
        "yaml" => {
            let v = yaml_to_json(text).map_err(|e| {
                ConfigReadError::Decode(format!(
                    "infra/conf/serial: failed to convert yaml to json > {e}"
                ))
            })?;
            serde_json::to_string(&v).map_err(|e| {
                ConfigReadError::Decode(format!(
                    "infra/conf/serial: failed to convert yaml to json > {e}"
                ))
            })
        }
        "toml" => {
            // 官方先 `toml.Unmarshal` 成 map，再 `json.Marshal`；Inf/NaN 在这一步被拒。
            if let Some(tag) = toml_non_finite_tag(text) {
                return Err(ConfigReadError::Decode(format!(
                    "infra/conf/serial: failed to convert map to json > json: unsupported value: {tag}"
                )));
            }
            let v = toml_to_json(text).map_err(|e| {
                ConfigReadError::Decode(format!(
                    "infra/conf/serial: failed to convert toml to map > {e}"
                ))
            })?;
            serde_json::to_string(&v).map_err(|e| {
                ConfigReadError::Decode(format!(
                    "infra/conf/serial: failed to convert map to json > {e}"
                ))
            })
        }
        _ => Ok(text.to_string()),
    }
}

pub fn read_config_json(path: &str) -> Result<(String, &'static str), ConfigReadError> {
    let fmt = config_format(path);
    read_config_json_with(path, fmt)
}

/// 同上，但格式**只按扩展名**判断（官方 `core.GetMergedConfig`，`-dump` 走这条）。
pub fn read_config_json_by_ext(path: &str) -> Result<(String, &'static str), ConfigReadError> {
    let fmt = config_format_by_ext(path);
    read_config_json_with(path, fmt)
}

/// go-yaml（`yaml_parser_update_buffer`）的 UTF-8 校验：按首字节定序列宽度，
/// 逐字节检查续字节、最小长度（拒绝 overlong）、代理区与上限。报错不带行列位置。
fn yaml_utf8_error(raw: &[u8]) -> Option<&'static str> {
    let mut i = 0usize;
    while i < raw.len() {
        let o = raw[i];
        let w: usize = if o & 0x80 == 0 {
            1
        } else if o & 0xE0 == 0xC0 {
            2
        } else if o & 0xF0 == 0xE0 {
            3
        } else if o & 0xF8 == 0xF0 {
            4
        } else {
            return Some("invalid leading UTF-8 octet");
        };
        if i + w > raw.len() {
            return Some("incomplete UTF-8 octet sequence");
        }
        let mut value = (o & (0xFFu8 >> w as u32)) as u32;
        for k in 1..w {
            let b = raw[i + k];
            if b & 0xC0 != 0x80 {
                return Some("invalid trailing UTF-8 octet");
            }
            value = (value << 6) + (b & 0x3F) as u32;
        }
        let ok = (w == 1 && value < 0x80)
            || (w == 2 && value >= 0x80)
            || (w == 3 && value >= 0x800)
            || (w == 4 && value >= 0x10000);
        if !ok {
            return Some("invalid length of a UTF-8 sequence");
        }
        if (0xD800..=0xDFFF).contains(&value) || value > 0x10FFFF {
            return Some("invalid Unicode character");
        }
        i += w;
    }
    None
}

/// 非法 UTF-8 字节在「值位置」时，Go 的 `encoding/json` 报
/// `invalid character '\xNN' looking for beginning of value`，位置按**原始字节**偏移算。
/// 本仓此前用 `String::from_utf8_lossy` 后交给 serde，字节被替换成 U+FFFD，
/// 字符与位置串都会偏。这里在转换前按原始字节复刻。
pub fn json_non_utf8_error(raw: &[u8], fmt: &str) -> Option<String> {
    if fmt != "json" && fmt != "jsonc" {
        return None;
    }
    std::str::from_utf8(raw).err()?;
    // 位置串按**剥注释后**的字节算：官方 `DecodeJSONConfig` 用 `io.TeeReader`
    // 记录的是 `json_reader.Reader` 的输出，`findOffset` 也在那份字节上走。
    // strict 模式走 `json.Unmarshal`：不剥注释，注释本身就算语法错。
    let strict = strict_json_enabled();
    let stripped = if strict {
        raw.to_vec()
    } else {
        strip_json_comments(raw)
    };
    let err = std::str::from_utf8(&stripped).err()?;
    let pos = err.valid_up_to();
    let prefix = stripped[..pos].to_vec();
    // 非法字节落在字符串字面量里时 Go 直接接受（Unmarshal 到 string 会替换为 U+FFFD）。
    if json_string_open(&prefix) {
        return None;
    }
    // 非法字节之前已经是完整的 JSON 值：官方 `json.Decoder` 只解第一个值，
    // 尾部垃圾（含非法字节）不校验（`{"a":1}\xff` 判 OK）。
    // 前缀若已能解析出完整值 → 尾部垃圾不校验；前缀若是「合法但未结束」（`Eof`）→
    // Decoder 会继续读到非法字节，交给下面的报文；前缀本身已有语法错 → 官方在到达
    // 非法字节前就失败，语法错优先，这里不插手（返回 None 由正常解析路径报）。
    match serde_json::from_slice::<Value>(&prefix) {
        Ok(_) => {
            if strict {
                // strict 下 `json.Unmarshal` 校验整个输入：完整值后面还有非法字节时
                // 报 `invalid character '\xNN' after top-level value`（无位置串）。
                let byte = stripped[pos];
                return Some(format!(
                    "{} > invalid character '\\x{byte:02x}' after top-level value",
                    json_error_prefix()
                ));
            }
            return None;
        }
        Err(e) if e.classify() != serde_json::error::Category::Eof => return None,
        Err(_) => {}
    }
    let byte = stripped[pos];
    let phrase = json_state_phrase(&stripped[..pos]);
    let base = format!("invalid character '\\x{byte:02x}' {phrase}");
    let off = pos + 1;
    let Some(msg) = (off < stripped.len()).then(|| {
        let mut line = 1usize;
        let mut ch = 0usize;
        for &x in stripped.iter().take(off) {
            if x == b'\n' {
                line += 1;
                ch = 0;
            } else {
                ch += 1;
            }
        }
        format!("at line {line} char {ch} > {base}")
    }) else {
        return Some(format!("{} > {base}", json_error_prefix()));
    };
    Some(format!("{} {msg}", json_error_prefix()))
}

/// `xray convert json` 那条路：官方 `json.Unmarshal` 直接吃文件字节，
/// 非 UTF-8 时文案**不带** `at line … char … > ` 位置前缀，只有
/// `invalid character '\xNN' <限定语>`。
///
/// 与本仓配置读取路径（`json_non_utf8_error`）的分工：字符串字面量内的非法字节两边
/// 都放行；前缀已是完整值时报 `after top-level value`；其余按 scanner 状态给限定语。
pub fn json_unmarshal_non_utf8_error(raw: &[u8]) -> Option<String> {
    let err = std::str::from_utf8(raw).err()?;
    let pos = err.valid_up_to();
    if json_string_open(&raw[..pos]) {
        return None;
    }
    let byte = raw[pos];
    match serde_json::from_slice::<serde_json::Value>(&raw[..pos]) {
        Ok(_) => Some(format!(
            "invalid character '\\x{byte:02x}' after top-level value"
        )),
        Err(e) if e.classify() != serde_json::error::Category::Eof => None,
        Err(_) => Some(format!(
            "invalid character '\\x{byte:02x}' {}",
            json_state_phrase(&raw[..pos])
        )),
    }
}

/// 前缀末尾的解析状态（Go `encoding/json` scanner 的 state 分支），决定
/// `invalid character '\xNN' <限定语>` 里的限定语。
fn json_state_phrase(b: &[u8]) -> &'static str {
    #[derive(PartialEq, Clone, Copy)]
    enum St {
        Value,
        AfterValue,
        KeyOrEnd,
        AfterKey,
    }
    let mut stack: Vec<u8> = Vec::new();
    let mut st = St::Value;
    let mut i = 0usize;
    let skip_string = |i: &mut usize| {
        // 跳过已闭合的字符串（调用时 b[*i] == '"'）
        *i += 1;
        while *i < b.len() {
            match b[*i] {
                b'\\' => *i += 2,
                b'"' => {
                    *i += 1;
                    return;
                }
                _ => *i += 1,
            }
        }
    };
    while i < b.len() {
        let c = b[i];
        if c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' {
            i += 1;
            continue;
        }
        // 简易注释跳过（jsonc）：`//` 到行尾、`/* */` 到闭合
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        match st {
            St::Value => match c {
                b'{' => {
                    stack.push(b'{');
                    st = St::KeyOrEnd;
                    i += 1;
                }
                b'[' => {
                    stack.push(b'[');
                    st = St::Value;
                    i += 1;
                }
                b'"' => {
                    skip_string(&mut i);
                    st = St::AfterValue;
                }
                _ => {
                    while i < b.len()
                        && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
                    {
                        i += 1;
                    }
                    st = St::AfterValue;
                }
            },
            St::KeyOrEnd => {
                if c == b'"' {
                    skip_string(&mut i);
                    st = St::AfterKey;
                } else {
                    stack.pop();
                    st = St::AfterValue;
                    i += 1;
                }
            }
            St::AfterKey => {
                st = St::Value;
                i += 1;
            }
            St::AfterValue => match c {
                b',' => {
                    st = if stack.last() == Some(&b'{') {
                        St::KeyOrEnd
                    } else {
                        St::Value
                    };
                    i += 1;
                }
                b'}' | b']' => {
                    stack.pop();
                    st = St::AfterValue;
                    i += 1;
                }
                _ => i += 1,
            },
        }
    }
    match st {
        St::Value => "looking for beginning of value",
        St::KeyOrEnd => "looking for beginning of object key string",
        St::AfterKey => "after object key",
        St::AfterValue => match stack.last() {
            Some(b'{') => "after object key:value pair",
            Some(_) => "after array element",
            None => "after top-level value",
        },
    }
}

/// 前缀里是否还有未闭合的 JSON 字符串（引号配对 + 转义）。
fn json_string_open(b: &[u8]) -> bool {
    let mut in_str = false;
    let mut esc = false;
    for &c in b {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
        }
    }
    in_str
}

fn read_config_json_with(
    path: &str,
    fmt: &'static str,
) -> Result<(String, &'static str), ConfigReadError> {
    let raw = crate::pbjson::read_input(path).map_err(|e| {
        // `read_input` 自带 `failed to load config: ` 前缀，这里保留 `open <path>: <reason>`
        ConfigReadError::Open(
            e.strip_prefix("failed to load config: ")
                .map(|x| x.to_string())
                .unwrap_or(e),
        )
    })?;
    if let Some(msg) = json_non_utf8_error(&raw, fmt) {
        return Err(ConfigReadError::Decode(msg));
    }
    if fmt == "yaml" {
        if let Some(why) = yaml_utf8_error(&raw) {
            return Err(ConfigReadError::Decode(format!(
                "infra/conf/serial: failed to convert yaml to json > yaml: {why}"
            )));
        }
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    let json_text = convert_text_to_json(&text, fmt)?;
    Ok((json_text, fmt))
}

// --------------------------------------------- Go `encoding/json` 重复键合并

/// 同一个 JSON 对象里出现重复键时，Go `encoding/json` 不是「后者整体替换」，而是把
/// 后一个值**解码进已经存在的目标**：
/// - 目标是 struct / map：逐字段合并，后者没提到的字段保留前值；
/// - 目标是 slice：按下标就地解码（元素再逐字段合并），多出来的追加，不足则截断；
/// - 其他情况（标量覆盖、`null` 清零、类型不同）才由后者决定。
///
/// 官方 `serial.DecodeJSONConfig` 直接 `json.NewDecoder(...).Decode(&conf.Config)`，所以
/// 用户漏改重复键时配置是「合并」生效，而不是后者覆盖。这里用一个保留重复键的中间树
/// 复刻这套语义，最后仍还原成 `serde_json::Value` 走原流程。
#[derive(Debug, Clone)]
pub(crate) enum GoNode {
    Null,
    Bool(bool),
    Num(serde_json::Number),
    Str(String),
    Arr(Vec<GoNode>),
    Obj(Vec<(String, GoNode)>),
}

/// 官方 `encoding/json` 里「后值整段替换」而不是「逐字段合并」的路径。
///
/// 这些 struct/字段带自定义 `UnmarshalJSON`（或 map 元素是指针），解码时每次都新建
/// 目标对象，重复键的前一段被整体丢弃：
/// - `dns.hosts`：`infra/conf.HostsWrapper.UnmarshalJSON` 每次 `make(map)`；
/// - `routing.rules`：`[]json.RawMessage`，`RawMessage.UnmarshalJSON` 整体替换每项；
/// - `policy.levels` 下的一级键：`map[uint32]*Policy`，map 元素不可寻址，每次 `reflect.New`。
fn replaces_instead_of_merges(path: &str, parent: &str) -> bool {
    matches!(path, "dns.hosts" | "routing.rules") || parent == "policy.levels"
}

/// `inbounds[].port` 是 `PortList`，`UnmarshalJSON` 每次 append：同名键（含跨
/// `inbounds` 两段按下标合并的元素）都是累加而不是覆盖。
fn port_list_appends(path: &str) -> bool {
    // 官方 `PortList.UnmarshalJSON` 永远 append，所以顶层 `inbounds` 重复出现（或 `PORT`
    // / `port` 大小写变体并存）时每一轮都会累加，dump 出来是 `25493,25493` 这种。
    let mut it = path.rsplit('.');
    let leaf = it.next().unwrap_or("");
    let parent = it.next().unwrap_or("");
    parent.eq_ignore_ascii_case("inbounds") && leaf.eq_ignore_ascii_case("port")
}

fn port_text(node: &GoNode) -> Option<String> {
    match node {
        GoNode::Num(n) => Some(n.to_string()),
        GoNode::Str(s) => Some(s.clone()),
        _ => None,
    }
}

impl GoNode {
    /// 复刻「后值解码进已有目标」：对象逐键递归、数组按下标递归、其余覆盖。
    /// `path` 是当前节点的点分路径，用于 `replaces_instead_of_merges` 的官方特例。
    fn merge(&mut self, other: GoNode, path: &str) {
        match (self, other) {
            (GoNode::Obj(base), GoNode::Obj(more)) => {
                for (k, v) in more {
                    let child = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    let port_append = port_list_appends(&child)
                        .then(|| port_text(&v))
                        .flatten()
                        .and_then(|next| {
                            base.iter()
                                .find(|(bk, _)| *bk == k)
                                .and_then(|(_, old)| port_text(old))
                                .map(|prev| (prev, next))
                        });
                    match base.iter_mut().find(|(bk, _)| *bk == k) {
                        Some(slot) => {
                            if let Some((prev, next)) = port_append {
                                let merged = if prev.is_empty() {
                                    next
                                } else {
                                    format!("{prev},{next}")
                                };
                                slot.1 = GoNode::Str(merged);
                            } else if replaces_instead_of_merges(&child, path) {
                                slot.1 = v;
                            } else {
                                slot.1.merge(v, &child);
                            }
                        }
                        None => base.push((k, v)),
                    }
                }
            }
            (GoNode::Arr(base), GoNode::Arr(more)) => {
                let len = more.len();
                for (i, v) in more.into_iter().enumerate() {
                    match base.get_mut(i) {
                        Some(slot) => slot.merge(v, path),
                        None => base.push(v),
                    }
                }
                // `encoding/json` 解完数组后 `SetLen(len)`：短数组会把长数组截断。
                base.truncate(len);
            }
            (slot, other) => *slot = other,
        }
    }

    /// 两阶段解析的第一步：先按输入顺序收集（重复键并存），再在这里就地合并。
    ///
    /// 必须在拿到完整路径之后合并，才能对 `dns.hosts` / `routing.rules` /
    /// `policy.levels.<level>` 这类「官方整体替换」的路径走特例。
    fn resolve_duplicates(&mut self, path: &str) {
        match self {
            GoNode::Obj(entries) => {
                let taken = std::mem::take(entries);
                let mut out: Vec<(String, GoNode)> = Vec::with_capacity(taken.len());
                for (k, mut v) in taken {
                    let child = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    v.resolve_duplicates(&child);
                    match out.iter_mut().find(|(bk, _)| *bk == k) {
                        Some(slot) => {
                            if replaces_instead_of_merges(&child, path) {
                                slot.1 = v;
                            } else {
                                slot.1.merge(v, &child);
                            }
                        }
                        None => out.push((k, v)),
                    }
                }
                *entries = out;
            }
            GoNode::Arr(items) => {
                for item in items.iter_mut() {
                    item.resolve_duplicates(path);
                }
            }
            _ => {}
        }
    }

    /// 所有调用方都应该走这里：先把重复键按官方语义合并，再转成 `Value`。
    /// 直接 `into_value()` 会让重复键退化成「后者覆盖」。
    pub(crate) fn into_value_resolved(mut self) -> Value {
        self.resolve_duplicates("");
        self.into_value()
    }

    pub(crate) fn into_value(self) -> Value {
        match self {
            GoNode::Null => Value::Null,
            GoNode::Bool(b) => Value::Bool(b),
            GoNode::Num(n) => Value::Number(n),
            GoNode::Str(s) => Value::String(s),
            GoNode::Arr(items) => Value::Array(items.into_iter().map(GoNode::into_value).collect()),
            GoNode::Obj(entries) => {
                let mut map = Map::new();
                for (k, v) in entries {
                    map.insert(k, v.into_value());
                }
                Value::Object(map)
            }
        }
    }
}

struct GoNodeVisitor;

impl<'de> serde::de::Visitor<'de> for GoNodeVisitor {
    type Value = GoNode;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<GoNode, E> {
        Ok(GoNode::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<GoNode, E> {
        Ok(GoNode::Num(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<GoNode, E> {
        Ok(GoNode::Num(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<GoNode, E> {
        Ok(GoNode::Num(
            serde_json::Number::from_f64(v).unwrap_or_else(|| 0.into()),
        ))
    }

    fn visit_str<E>(self, v: &str) -> Result<GoNode, E> {
        Ok(GoNode::Str(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<GoNode, E> {
        Ok(GoNode::Str(v))
    }

    fn visit_unit<E>(self) -> Result<GoNode, E> {
        Ok(GoNode::Null)
    }

    fn visit_none<E>(self) -> Result<GoNode, E> {
        Ok(GoNode::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<GoNode, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(v) = seq.next_element::<GoNode>()? {
            items.push(v);
        }
        Ok(GoNode::Arr(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<GoNode, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        // 只按输入顺序收集（重复键暂时并存），合并交给 `resolve_duplicates`：
        // 那里才知道完整路径，能区分「逐字段合并」和官方的「整体替换」特例。
        let mut entries: Vec<(String, GoNode)> = Vec::new();
        while let Some((k, v)) = map.next_entry::<String, GoNode>()? {
            entries.push((k, v));
        }
        // 开了 `arbitrary_precision` 后，serde_json 把「带小数点/指数」的数字原样包成
        // `{"$serde_json::private::Number": "1.5"}` 结构体交给 visitor，这里还原成数字，
        // 否则浮点会被当成对象（顶层 `1.5` 会被误判为合法配置）。
        if let [(key, GoNode::Str(raw))] = entries.as_slice() {
            if key == "$serde_json::private::Number" {
                if let Ok(n) = raw.parse::<serde_json::Number>() {
                    return Ok(GoNode::Num(n));
                }
            }
        }
        Ok(GoNode::Obj(entries))
    }
}

impl<'de> serde::Deserialize<'de> for GoNode {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        d.deserialize_any(GoNodeVisitor)
    }
}

/// 带重复键合并语义的 JSON 解析。语法错时不在这里定文案，交回 `serde_json` 报原有错误。
fn parse_json_go_merge(text: &str) -> Result<Value, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_str(text);
    let mut node = <GoNode as serde::Deserialize>::deserialize(&mut de)?;
    de.end()?;
    node.resolve_duplicates("");
    Ok(node.into_value())
}

#[cfg(test)]
mod configfmt_json_dup_key_tests {
    use super::*;

    fn p(s: &str) -> Value {
        parse_json_go_merge(s).expect("应解析成功")
    }

    #[test]
    fn inbound_port_appends_across_duplicate_array_sections() {
        // 官方 `[]*InboundDetourConfig`：两次解码复用同一元素指针，`PortList` 逐次 append。
        let v = p(concat!(
            r#"{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"#,
            r#""inbounds":[{"port":1081,"protocol":"socks","settings":{}}]}"#
        ));
        assert_eq!(v["inbounds"][0]["port"], Value::String("1080,1081".into()));
        // 单个对象内重复 `port` 由 jsonspan 侧折叠成串，这里再遇一段仍继续累加。
        let v = p(concat!(
            r#"{"inbounds":[{"port":"1080,1081","protocol":"socks","settings":{}}],"#,
            r#""inbounds":[{"port":"1082"}]}"#
        ));
        assert_eq!(
            v["inbounds"][0]["port"],
            Value::String("1080,1081,1082".into())
        );
        // 非 PortList 路径不受影响：`dns.servers[].port` 仍是覆盖语义。
        let v = p(r#"{"dns":{"servers":[{"address":"1.1.1.1","port":53,"port":54}]}}"#);
        assert_eq!(v["dns"]["servers"][0]["port"], serde_json::json!(54));
    }

    #[test]
    fn duplicate_object_keys_merge_field_wise() {
        // 官方：`{"log":{"loglevel":"warning"},"log":{"access":"none"}}` 两段都保留
        let v = p(r#"{"log":{"loglevel":"warning"},"log":{"access":"none"}}"#);
        assert_eq!(v["log"]["loglevel"], Value::String("warning".into()));
        assert_eq!(v["log"]["access"], Value::String("none".into()));
    }

    #[test]
    fn duplicate_array_merges_by_index_and_truncates() {
        // 官方：下标就地合并（tag 保留前值、protocol 被后值覆盖），长度取后值
        let v = p(concat!(
            r#"{"outbounds":[{"tag":"a","protocol":"freedom"},{"tag":"b","protocol":"blackhole"}],"#,
            r#""outbounds":[{"protocol":"socks"}]}"#
        ));
        let arr = v["outbounds"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["tag"], Value::String("a".into()));
        assert_eq!(arr[0]["protocol"], Value::String("socks".into()));
    }

    #[test]
    fn duplicate_array_appends_extra_elements() {
        let v = p(r#"{"a":[1],"a":[2,3]}"#);
        assert_eq!(v["a"], serde_json::json!([2, 3]));
    }

    #[test]
    fn custom_unmarshal_paths_replace_instead_of_merge() {
        // `dns.hosts`：官方 `HostsWrapper.UnmarshalJSON` 每次重建 map，前段整段丢弃。
        let v = p(r#"{"dns":{"hosts":{"a.com":"1.1.1.1"},"hosts":{"b.com":"2.2.2.2"}}}"#);
        assert!(v["dns"]["hosts"].get("a.com").is_none(), "{v}");
        assert_eq!(v["dns"]["hosts"]["b.com"], Value::String("2.2.2.2".into()));

        // `policy.levels.<level>`：map 元素是指针，每次 `reflect.New`，同名 level 整段替换。
        let v = p(
            r#"{"policy":{"levels":{"0":{"statsUserUplink":true}},"levels":{"0":{"statsUserDownlink":true}}}}"#,
        );
        assert!(
            v["policy"]["levels"]["0"].get("statsUserUplink").is_none(),
            "{v}"
        );
        assert_eq!(
            v["policy"]["levels"]["0"]["statsUserDownlink"],
            Value::Bool(true)
        );

        // 不同 level 仍然并存（不是整段替换 map）。
        let v = p(
            r#"{"policy":{"levels":{"0":{"statsUserUplink":true}},"levels":{"1":{"statsUserDownlink":true}}}}"#,
        );
        assert_eq!(
            v["policy"]["levels"]["0"]["statsUserUplink"],
            Value::Bool(true)
        );
        assert_eq!(
            v["policy"]["levels"]["1"]["statsUserDownlink"],
            Value::Bool(true)
        );

        // `routing.rules`：`[]json.RawMessage`，后值整段替换（长度按后值截断）。
        let v = p(concat!(
            r#"{"routing":{"rules":[{"outboundTag":"direct","domain":["a.com"]},{"outboundTag":"blocked"}],"#,
            r#""rules":[{"domain":["c.com"]}]}}"#
        ));
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{v}");
        assert!(rules[0].get("outboundTag").is_none(), "{v}");
        assert_eq!(rules[0]["domain"][0], Value::String("c.com".into()));
    }

    #[test]
    fn duplicate_null_resets_and_scalar_overwrites() {
        // 官方：后值 `null` 把字段清零；标量直接覆盖
        let v = p(r#"{"log":{"loglevel":"warning"},"log":null,"n":1,"n":2}"#);
        assert_eq!(v["log"], Value::Null);
        assert_eq!(v["n"], serde_json::json!(2));
    }

    #[test]
    fn nested_duplicate_keys_inside_array_elements_merge() {
        let v = p(concat!(
            r#"{"outbounds":[{"settings":{"servers":[{"address":"1.1.1.1","port":1},{"address":"2.2.2.2"}]}}],"#,
            r#""outbounds":[{"settings":{"servers":[{"port":9}]}}]}"#
        ));
        let sv = &v["outbounds"][0]["settings"]["servers"];
        assert_eq!(sv.as_array().unwrap().len(), 1);
        assert_eq!(sv[0]["address"], Value::String("1.1.1.1".into()));
        assert_eq!(sv[0]["port"], serde_json::json!(9));
    }

    #[test]
    fn no_duplicates_keeps_document_order_and_values() {
        let v = p(r#"{"b":1,"a":{"y":2,"x":3}}"#);
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["b", "a"]);
        let inner: Vec<&String> = v["a"].as_object().unwrap().keys().collect();
        assert_eq!(inner, vec!["y", "x"]);
    }

    #[test]
    fn numbers_with_fraction_or_exponent_stay_numbers() {
        // `arbitrary_precision` 下 serde_json 把带小数点/指数的数字包成
        // `{"$serde_json::private::Number": …}` 交给 visitor，必须还原成数字，
        // 否则顶层 `1.5` 会被当成合法对象配置（官方报 `cannot unmarshal number`）。
        let v = p(r#"{"a":1.5,"b":1e3,"c":1,"d":-0.25}"#);
        for k in ["a", "b", "c", "d"] {
            assert!(v[k].is_number(), "{k} 应是数字，实际 {:?}", v[k]);
        }
    }

    #[test]
    fn invalid_json_still_errors() {
        assert!(parse_json_go_merge(r#"{"a":}"#).is_err());
        assert!(parse_json_go_merge(r#"{"a":1} {"b":2}"#).is_err());
    }
}

/// 按扩展名加载配置为 JSON AST：json/jsonc 走注释剥离，yaml/toml 先转 JSON。
pub fn load_config_value(path: &str) -> Result<Value, String> {
    let format = if path == "stdin:" {
        "json"
    } else {
        let f = format_of(path);
        if f.is_empty() {
            "json"
        } else {
            f
        }
    };
    // 官方 `mergeConfigs` 的包装：读文件错是 `failed to read config: &{Name:… Format:…} > …`，
    // 解码/格式转换错是 `failed to decode config: &{Name:… Format:…} > …`，外层统一
    // `failed to load config: `。
    let decode_chain = |detail: String| -> String {
        format!(
            "failed to load config: infra/conf/serial: failed to decode config: &{{Name:{path} Format:{format}}} > \
infra/conf/serial: {detail}"
        )
    };
    let raw = read_input(path).map_err(|e| {
        let detail = e
            .strip_prefix("failed to load config: ")
            .unwrap_or(&e)
            .to_string();
        format!(
            "failed to load config: infra/conf/serial: failed to read config: &{{Name:{path} Format:{format}}} > {detail}"
        )
    })?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let json_text: String = match format {
        "protobuf" => {
            return Err(format!(
                "failed to decode config: unsupported protobuf here: {path}"
            ))
        }
        "yaml" => {
            let v = yaml_to_json(&text)
                .map_err(|e| decode_chain(format!("failed to convert yaml to json > {e}")))?;
            serde_json::to_string(&v)
                .map_err(|e| decode_chain(format!("failed to convert yaml to json > {e}")))?
        }
        "toml" => {
            let v = toml_to_json(&text)
                .map_err(|e| decode_chain(format!("failed to convert toml to map > {e}")))?;
            serde_json::to_string(&v)
                .map_err(|e| decode_chain(format!("failed to convert map to json > {e}")))?
        }
        _ => text,
    };
    // 空文件/纯空白/只有注释：官方 convert 同样先过 `failed to decode config: &{…}` 这层，
    // 再是 `failed to read config file > EOF`（strict 模式为
    // `failed to parse remote JSON config > unexpected end of JSON input`）。
    let cleaned = decode_json_text(&json_text).map_err(|e| {
        decode_chain(
            e.strip_prefix("infra/conf/serial: ")
                .unwrap_or(&e)
                .to_string(),
        )
    })?;
    // 官方 convert 与 `-test` 共用同一个 `DecodeJSONConfig`：语法错、解码期类型错
    // 都要在这里就以 Go 文案 + `failed to load config: …` 外包装返回。
    let parsed: Value = crate::conf::config::convert_decode_value(&cleaned, path)?;
    // `convert pb` 这条链也走这里：`h2Params` / xdrive `template` 在官方是
    // `json.RawMessage`，pb 里存源文件原文，先登记再构建。
    crate::conf::rawjson::record_from_source(&cleaned);
    Ok(parsed)
}

// ---------------------------------------------------------------- Override

pub(crate) fn get_ci<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(v) = obj.get(key) {
        return Some(v);
    }
    let lower = key.to_ascii_lowercase();
    obj.iter()
        .find(|(k, _)| k.to_ascii_lowercase() == lower)
        .map(|(_, v)| v)
}

fn remove_ci(obj: &mut Map<String, Value>, key: &str) -> Option<Value> {
    let lower = key.to_ascii_lowercase();
    let found = obj
        .keys()
        .find(|k| k.to_ascii_lowercase() == lower)
        .cloned();
    found.and_then(|k| obj.remove(&k))
}

/// 复刻 `conf.Config.Override(o, fn)`：段整体替换，inbounds 按 tag 替换/追加，
/// outbounds 按 tag 替换，未命中时按文件名含 "tail" 决定 append 还是 prepend。
pub fn override_config(base: &mut Value, next: &Value, fn_name: &str) {
    let (Some(b), Some(n)) = (base.as_object_mut(), next.as_object()) else {
        return;
    };
    for section in [
        "log",
        "routing",
        "dns",
        "transport",
        "policy",
        "api",
        "metrics",
        "stats",
        "reverse",
        "fakedns",
        "observatory",
        "burstObservatory",
        "version",
        "geodata",
    ] {
        if let Some(v) = get_ci(n, section) {
            if !v.is_null() {
                remove_ci(b, section);
                b.insert(section.to_string(), v.clone());
            }
        }
    }
    // env 是逐键合并
    if let Some(Value::Object(env_next)) = get_ci(n, "env") {
        let key = if b.keys().any(|k| k.eq_ignore_ascii_case("env")) {
            b.keys()
                .find(|k| k.eq_ignore_ascii_case("env"))
                .cloned()
                .unwrap()
        } else {
            "env".to_string()
        };
        let entry = b.entry(key).or_insert_with(|| Value::Object(Map::new()));
        if let Some(env_base) = entry.as_object_mut() {
            for (k, v) in env_next {
                env_base.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(Value::Array(in_next)) = get_ci(n, "inbounds") {
        if !in_next.is_empty() {
            let key = b
                .keys()
                .find(|k| k.eq_ignore_ascii_case("inbounds"))
                .cloned()
                .unwrap_or_else(|| "inbounds".to_string());
            let slot = b.entry(key).or_insert_with(|| Value::Array(Vec::new()));
            if !slot.is_array() {
                *slot = Value::Array(Vec::new());
            }
            let arr = slot.as_array_mut().unwrap();
            for item in in_next {
                let tag = tag_of(item);
                let idx = arr.iter().position(|x| tag_of(x) == tag);
                match idx {
                    Some(i) => arr[i] = item.clone(),
                    None => arr.push(item.clone()),
                }
            }
        }
    }

    if let Some(Value::Array(ob_next)) = get_ci(n, "outbounds") {
        if !ob_next.is_empty() {
            let key = b
                .keys()
                .find(|k| k.eq_ignore_ascii_case("outbounds"))
                .cloned()
                .unwrap_or_else(|| "outbounds".to_string());
            let slot = b.entry(key).or_insert_with(|| Value::Array(Vec::new()));
            if !slot.is_array() {
                *slot = Value::Array(Vec::new());
            }
            let arr = slot.as_array_mut().unwrap();
            let tail = fn_name.to_ascii_lowercase().contains("tail");
            let mut prepends: Vec<Value> = Vec::new();
            for item in ob_next {
                let tag = tag_of(item);
                let idx = arr.iter().position(|x| tag_of(x) == tag);
                match idx {
                    Some(i) => arr[i] = item.clone(),
                    None => {
                        if tail {
                            arr.push(item.clone());
                        } else {
                            prepends.push(item.clone());
                        }
                    }
                }
            }
            if !tail && !prepends.is_empty() {
                let mut merged = prepends;
                merged.append(arr);
                *arr = merged;
            }
        }
    }
}

fn tag_of(item: &Value) -> String {
    item.as_object()
        .and_then(|o| get_ci(o, "tag"))
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonc_strips_comments_but_keeps_strings() {
        let raw = br#"{
  # python
  "log": {"loglevel": "warning"}, // java
  /* block
     comment */
  "dns": {"servers": ["https://dns.example/q#frag"]}
}"#;
        let out = strip_json_comments(raw);
        let text = String::from_utf8(out).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["dns"]["servers"][0],
            Value::String("https://dns.example/q#frag".into())
        );
        assert_eq!(v["log"]["loglevel"], Value::String("warning".into()));
    }

    #[test]
    fn yaml_maps_indentless_sequences_and_scalars() {
        let text = "\
log:
  loglevel: warning
inbounds:
- tag: s
  port: 1080
  protocol: socks
  settings:
    auth: noauth
    udp: true
outbounds:
- tag: d
  protocol: freedom
  settings:
    domainStrategy: UseIP
    finalRules:
      - action: allow
        network: tcp,udp
        delay: 1
flow: {a: 1, b: [x, \"y z\"]}
quoted: 'it''s'
";
        let v = yaml_to_json(text).unwrap();
        assert_eq!(v["inbounds"][0]["port"], Value::from(1080));
        assert_eq!(v["inbounds"][0]["settings"]["udp"], Value::Bool(true));
        assert_eq!(
            v["outbounds"][0]["settings"]["finalRules"][0]["action"],
            Value::String("allow".into())
        );
        assert_eq!(v["flow"]["b"][1], Value::String("y z".into()));
        assert_eq!(v["quoted"], Value::String("it's".into()));
    }

    #[test]
    fn yaml_parses_block_scalars_and_null() {
        let text = "a: |\n  line1\n  line2\nb: ~\nc: \"x\\ty\"\n";
        let v = yaml_to_json(text).unwrap();
        assert_eq!(v["a"], Value::String("line1\nline2\n".into()));
        assert_eq!(v["b"], Value::Null);
        assert_eq!(v["c"], Value::String("x\ty".into()));
    }

    #[test]
    fn toml_maps_tables_and_arrays() {
        let text = "\
[log]
loglevel = \"warning\"

[[inbounds]]
tag = \"s\"
port = 1080
protocol = \"socks\"
[inbounds.settings]
auth = \"noauth\"

[outbounds]
tags = [\"a\", \"b\"]
";
        let v = toml_to_json(text).unwrap();
        assert_eq!(v["log"]["loglevel"], Value::String("warning".into()));
        assert_eq!(v["inbounds"][0]["port"], Value::from(1080));
        assert_eq!(
            v["inbounds"][0]["settings"]["auth"],
            Value::String("noauth".into())
        );
        assert_eq!(v["outbounds"]["tags"][1], Value::String("b".into()));
    }

    #[test]
    fn override_replaces_sections_and_merges_tags() {
        let mut base: Value = serde_json::from_str(
            r#"{"log":{"loglevel":"info"},"inbounds":[{"tag":"a","port":1},{"tag":"b","port":2}],
                "outbounds":[{"tag":"x"},{"tag":"y"}],"env":{"K":"1"}}"#,
        )
        .unwrap();
        let next: Value = serde_json::from_str(
            r#"{"log":{"loglevel":"debug"},"inbounds":[{"tag":"b","port":9},{"tag":"c","port":3}],
                "outbounds":[{"tag":"z"}],"env":{"L":"2"}}"#,
        )
        .unwrap();
        override_config(&mut base, &next, "extra.json");
        assert_eq!(base["log"]["loglevel"], Value::String("debug".into()));
        assert_eq!(base["inbounds"][1]["port"], Value::from(9));
        assert_eq!(base["inbounds"][2]["tag"], Value::String("c".into()));
        assert_eq!(base["outbounds"][0]["tag"], Value::String("z".into()));
        assert_eq!(base["outbounds"][1]["tag"], Value::String("x".into()));
        assert_eq!(base["env"]["K"], Value::String("1".into()));
        assert_eq!(base["env"]["L"], Value::String("2".into()));

        let mut base2: Value = serde_json::from_str(r#"{"outbounds":[{"tag":"x"}]}"#).unwrap();
        let next2: Value = serde_json::from_str(r#"{"outbounds":[{"tag":"z"}]}"#).unwrap();
        override_config(&mut base2, &next2, "tail.json");
        assert_eq!(base2["outbounds"][1]["tag"], Value::String("z".into()));
    }

    #[test]
    fn decode_json_text_empty_inputs_are_eof() {
        for t in ["", "   ", "\n\t \n"] {
            let e = decode_json_text(t).unwrap_err();
            assert_eq!(e, "infra/conf/serial: failed to read config file > EOF");
        }
    }

    #[test]
    fn decode_json_text_comment_only_is_eof() {
        // 官方 `json.Decoder` 读到流结束报 `EOF`：只有注释不等于空配置。
        for t in ["// hi\n", "# py\n", "/* block */\n", "//a\n/*b*/\n#c\n"] {
            let e = match decode_json_text(t) {
                Ok(v) => panic!("{t:?} 不应通过：{v}"),
                Err(e) => e,
            };
            assert_eq!(e, "infra/conf/serial: failed to read config file > EOF");
        }
    }

    #[test]
    fn decode_json_text_strips_comments_for_payload() {
        let out = decode_json_text("{\n // c\n \"log\": {\"loglevel\": \"warning\"}\n}").unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["log"]["loglevel"], Value::String("warning".into()));
    }

    #[test]
    fn config_format_by_extension() {
        // 只测纯扩展名口径：`config_format` 会先看 `-format` 全局覆盖，
        // 那个全局在并行单测里会被别的测试改写，不适合在这里断言。
        assert_eq!(config_format_by_ext("a.json"), "json");
        assert_eq!(config_format_by_ext("a.jsonc"), "json");
        assert_eq!(config_format_by_ext("a.yaml"), "yaml");
        assert_eq!(config_format_by_ext("a.yml"), "yaml");
        assert_eq!(config_format_by_ext("a.toml"), "toml");
        assert_eq!(config_format_by_ext("stdin:"), "json");
        assert_eq!(config_format_by_ext("a.txt"), "");
        assert_eq!(config_format_by_ext("nodot"), "");
    }

    #[test]
    fn toml_number_overflow_matches_go_strconv() {
        // 官方把字面量剥掉下划线与进制前缀后交给 strconv，文案、列号都按此复刻。
        let cases = [
            (
                "x = 18446744073709551616\n",
                "(1, 5): strconv.ParseUint: parsing \"18446744073709551616\": value out of range",
            ),
            (
                "x = -9223372036854775809\n",
                "(1, 5): strconv.ParseInt: parsing \"-9223372036854775809\": value out of range",
            ),
            (
                "x = +9223372036854775808\n",
                "(1, 5): strconv.ParseUint: parsing \"+9223372036854775808\": invalid syntax",
            ),
            (
                "x = 0xFFFFFFFFFFFFFFFFF\n",
                "(1, 5): strconv.ParseUint: parsing \"FFFFFFFFFFFFFFFFF\": value out of range",
            ),
            (
                "x = 99_999_999_999_999_999_999\n",
                "(1, 5): strconv.ParseUint: parsing \"99999999999999999999\": value out of range",
            ),
            (
                "x = -9_223_372_036_854_775_809\n",
                "(1, 5): strconv.ParseInt: parsing \"-9223372036854775809\": value out of range",
            ),
            (
                "x = 0o7777777777777777777777\n",
                "(1, 5): strconv.ParseUint: parsing \"7777777777777777777777\": value out of range",
            ),
            (
                "x = 1e400\n",
                "(1, 5): strconv.ParseFloat: parsing \"1e400\": value out of range",
            ),
            (
                "x = [1e400]\n",
                "(1, 6): strconv.ParseFloat: parsing \"1e400\": value out of range",
            ),
        ];
        for (src, want) in cases {
            assert_eq!(toml_to_json(src).unwrap_err(), want, "输入: {src:?}");
        }
    }

    #[test]
    fn toml_error_text_is_single_line_with_position() {
        let e = toml_to_json("[log\n").unwrap_err();
        assert!(!e.contains('\n'), "多行诊断未压缩: {e}");
        assert!(e.starts_with('('), "缺少位置前缀: {e}");
    }

    #[test]
    fn yaml_and_toml_agree_on_same_config() {
        let y = yaml_to_json("\"log\":\n  \"loglevel\": \"warning\"\n").unwrap();
        let t = toml_to_json("[log]\nloglevel = \"warning\"\n").unwrap();
        assert_eq!(y, t);
        assert_eq!(y["log"]["loglevel"], Value::String("warning".into()));
    }

    #[test]
    fn json_error_prefix_defaults_to_lax() {
        // 只有显式 `xray.json.strict` / `XRAY_JSON_STRICT` == "true" 才切严格前缀
        if std::env::var("XRAY_JSON_STRICT").is_err() && std::env::var("xray.json.strict").is_err()
        {
            assert_eq!(
                json_error_prefix(),
                "infra/conf/serial: failed to read config file"
            );
            assert!(!strict_json_enabled());
        }
    }
}

#[cfg(test)]
mod configfmt_gap_tests {
    use super::*;
    use serde_json::{json, Map, Value};

    #[test]
    fn dash_item_detects_yaml_sequence_marker() {
        assert!(is_dash_item("-"));
        assert!(is_dash_item("- "));
        assert!(is_dash_item("-\t"));
        // 无空格的 "-x" 不是序列项；前导空格也不匹配（函数不 trim）。
        assert!(!is_dash_item("-x"));
        assert!(!is_dash_item("--"));
        assert!(!is_dash_item(" -"));
        assert!(!is_dash_item(""));
    }

    #[test]
    fn split_key_colon_respects_quotes_and_brackets() {
        assert_eq!(split_key_colon("key: value"), Some(("key", "value")));
        assert_eq!(split_key_colon("key:"), Some(("key", "")));
        // 冒号后既无空格也不在结尾，不算 YAML 键值分隔。
        assert_eq!(split_key_colon("key:value"), None);
        // 引号 / 方括号内的冒号不分割。
        assert_eq!(split_key_colon(r#""a:b": v"#), Some(("\"a:b\"", "v")));
        assert_eq!(split_key_colon("'a:b': v"), Some(("'a:b'", "v")));
        assert_eq!(split_key_colon("[a:b]: v"), Some(("[a:b]", "v")));
        // 多个冒号取第一个合法分隔，值保留剩余冒号。
        assert_eq!(split_key_colon("a: b: c"), Some(("a", "b: c")));
        assert_eq!(split_key_colon("no colon"), None);
    }

    #[test]
    fn parse_yaml_plain_scalar_coercion() {
        // null 变体。
        for s in ["", "~", "null", "Null", "NULL"] {
            assert_eq!(parse_yaml_plain(s), Value::Null, "{}", s);
        }
        // 布尔真值/假值。
        for s in ["y", "Y", "yes", "true", "on"] {
            assert_eq!(parse_yaml_plain(s), Value::Bool(true), "{}", s);
        }
        for s in ["n", "N", "no", "false", "off"] {
            assert_eq!(parse_yaml_plain(s), Value::Bool(false), "{}", s);
        }
        // 十六进制与十进制整数。
        assert_eq!(parse_yaml_plain("0x1f"), json!(31));
        assert_eq!(parse_yaml_plain("42"), json!(42));
        // 整数值浮点转 i64，非整浮点保留 Number。
        assert_eq!(parse_yaml_plain("10.0"), json!(10));
        assert_eq!(parse_yaml_plain("3.5"), json!(3.5));
        // 含下划线的数字不被接受为数值，回落字符串。
        assert_eq!(
            parse_yaml_plain("1_000"),
            Value::String("1_000".to_string())
        );
        // 普通文本与非法十六进制回落字符串。
        assert_eq!(
            parse_yaml_plain("hello"),
            Value::String("hello".to_string())
        );
        assert_eq!(parse_yaml_plain("0xZZ"), Value::String("0xZZ".to_string()));
    }

    #[test]
    fn unescape_double_decodes_escapes_and_rejects_bad() {
        assert_eq!(unescape_double("abc").unwrap(), "abc");
        assert_eq!(unescape_double(r"a\nb").unwrap(), "a\nb");
        assert_eq!(unescape_double(r"tab\there").unwrap(), "tab\there");
        assert_eq!(unescape_double(r#"quote\"end"#).unwrap(), "quote\"end");
        assert_eq!(unescape_double(r"back\\slash").unwrap(), "back\\slash");
        assert_eq!(
            unescape_double(r"\0\a\b\f\r\v\e").unwrap(),
            "\0\u{7}\u{8}\u{c}\r\u{b}\u{1b}"
        );
        // Unicode 转义（x/u/U）。
        assert_eq!(unescape_double(r"\u0041").unwrap(), "A");
        assert_eq!(unescape_double(r"\x41").unwrap(), "A");
        assert_eq!(unescape_double(r"\U00000041").unwrap(), "A");

        // 孤立尾反斜杠、未知转义、非法/截断十六进制均报错。
        assert!(unescape_double(r"abc\").is_err());
        let e = unescape_double(r"\z").unwrap_err();
        assert!(e.contains("unknown escape character"), "{}", e);
        assert!(unescape_double(r"\uZZZZ").is_err());
        assert!(unescape_double(r"\u00").is_err());
    }

    #[test]
    fn remove_ci_deletes_case_insensitive_key() {
        let mut m = Map::new();
        m.insert("Tag".to_string(), json!(1));
        m.insert("other".to_string(), json!(2));
        // 命中大小写不同的 key 并移除，返回原值。
        let removed = remove_ci(&mut m, "tag");
        assert_eq!(removed, Some(json!(1)));
        assert!(!m.contains_key("Tag"));
        assert!(m.contains_key("other"));
        // 不存在的 key 返回 None 且不改动。
        assert_eq!(remove_ci(&mut m, "missing"), None);
        assert_eq!(m.len(), 1);
        // 全大写匹配。
        m.insert("TAG".to_string(), json!(3));
        assert_eq!(remove_ci(&mut m, "tag"), Some(json!(3)));
    }
}

#[cfg(test)]
mod configfmt_yaml_lines_gap_tests {
    use super::*;

    #[test]
    fn strip_yaml_comment_respects_quotes_and_hash_rules() {
        // 行尾注释（# 前为空白）被剥离并去尾空白。
        assert_eq!(strip_yaml_comment("key: value # comment"), "key: value");
        assert_eq!(strip_yaml_comment("  # 整行注释"), "");
        // # 紧跟非空白字符不是注释（YAML 规则）。
        assert_eq!(
            strip_yaml_comment("key: value#notcomment"),
            "key: value#notcomment"
        );
        // 双引号 / 单引号内的 # 保留。
        assert_eq!(strip_yaml_comment(r#"key: "a#b" # c"#), r#"key: "a#b""#);
        assert_eq!(strip_yaml_comment("key: 'a#b'"), "key: 'a#b'");
        // 双引号内的转义引号不提前闭合，其后的 # 仍在引号状态内。
        assert_eq!(
            strip_yaml_comment(r##"key: "a\"#b" # tail"##),
            r##"key: "a\"#b""##
        );
    }

    #[test]
    fn yaml_lines_skips_blank_comments_directives_and_keeps_indent_line() {
        let text = "# 注释\n\n---\n%YAML 1.1\n  a: 1\n    b: 2 # 行内注释\n";
        let lines = yaml_lines(text).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].text, "a: 1");
        assert_eq!(lines[0].indent, 2);
        assert_eq!(lines[0].line, 5); // 源文件 1-based 行号
        assert_eq!(lines[1].text, "b: 2");
        assert_eq!(lines[1].indent, 4);
        assert_eq!(lines[1].line, 6);
        // `...` 结束首个文档，其后的内容一律忽略（官方 dump 为 `{}`）。
        let ended = yaml_lines("# 注释\n\n---\n%YAML 1.1\n...\n  a: 1\n").unwrap();
        assert!(ended.is_empty());
    }

    #[test]
    fn yaml_lines_rejects_tab_indentation_with_source_line() {
        let yaml_err = |text: &str| match yaml_lines(text) {
            Err(e) => e,
            Ok(_) => panic!("expected yaml error for {text}"),
        };
        // 首个 token 位置上的 tab：官方 problem mark 为空，不带行号。
        let err = yaml_err("\ta: 1");
        assert_eq!(err, "yaml: found character that cannot start any token");
        // 多行中第二行 tab：错误行号透传为 line 2。
        let err = yaml_err("a: 1\n\tb: 2");
        assert!(err.contains("yaml: line 2"), "{}", err);
    }

    #[test]
    fn with_yaml_line_fills_missing_line_and_keeps_existing() {
        let wy = |src: usize, e: &str| with_yaml_line(src, e.to_string());
        assert_eq!(wy(3, "yaml: bad token"), "yaml: line 3: bad token");
        // 已带 line N 的诊断不重复添加。
        assert_eq!(
            wy(3, "yaml: line 9: already located"),
            "yaml: line 9: already located"
        );
        // 非 yaml: 前缀的错误原样返回。
        assert_eq!(wy(3, "other error"), "other error");
        // 空 body 也能补成带行号前缀。
        assert_eq!(wy(5, "yaml: "), "yaml: line 5: ");
    }
}

#[cfg(test)]
mod configfmt_fold_scalar_gap_tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn folded_block_scalar_keeps_blank_lines_and_more_indented() {
        // `>` 折叠：普通相邻行变空格；空行组与更深缩进行两侧保留换行。
        let v = yaml_to_json("log:\n  loglevel: >\n    x\n\n    y\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "x\ny\n");
        let v = yaml_to_json("log:\n  loglevel: >\n    x\n     y\n    z\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "x\n y\nz\n");
        let v = yaml_to_json("log:\n  loglevel: >\n    x\n\n\n    y\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "x\n\ny\n");
        let v = yaml_to_json("log:\n  loglevel: >-\n    x\n\n    y\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "x\ny");
        let v = yaml_to_json("log:\n  loglevel: >+\n    x\n\n\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "x\n\n\n");
        // 块首空行不参与块缩进推断（缩进由首个非空行决定）。
        let v = yaml_to_json("log:\n  loglevel: >\n\n    x\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "\nx\n");
    }

    #[test]
    fn fold_quoted_scalars_handles_multiline_scalars() {
        // 单个空行折成一个换行，紧随的下一行折成一个空格。
        assert_eq!(
            fold_quoted_scalars("k: 'a\n\n  b'\n"),
            vec![(1, "k: 'a\nb'".to_string(), true)]
        );
        assert_eq!(
            fold_quoted_scalars("k: \"a\n  b\"\n"),
            vec![(1, "k: \"a b\"".to_string(), true)]
        );
        // 扫到 EOF 仍未闭合：原样返回，交给上层报 unexpected end of stream。
        assert_eq!(
            fold_quoted_scalars("k: 'a\n"),
            vec![(1, "k: 'a".to_string(), false)]
        );
        // 引号已闭合的普通行不受影响。
        assert_eq!(
            fold_quoted_scalars("k: 'a'\n"),
            vec![(1, "k: 'a'".to_string(), false)]
        );
    }

    #[test]
    fn parse_scalar_token_arrays_and_objects() {
        assert_eq!(parse_scalar_token("[1, 2, 3]").unwrap(), json!([1, 2, 3]));
        assert_eq!(parse_scalar_token("[a, b]").unwrap(), json!(["a", "b"]));
        assert_eq!(
            parse_scalar_token("[[1, 2], [3]]").unwrap(),
            json!([[1, 2], [3]])
        );
        assert_eq!(parse_scalar_token("[]").unwrap(), json!([]));
        assert_eq!(parse_scalar_token("[ 1 , 2 ]").unwrap(), json!([1, 2]));

        assert_eq!(
            parse_scalar_token("{a: 1, b: 2}").unwrap(),
            json!({"a": 1, "b": 2})
        );
        assert_eq!(
            parse_scalar_token(r#"{"k": "v"}"#).unwrap(),
            json!({"k": "v"})
        );
        assert_eq!(parse_scalar_token("{}").unwrap(), json!({}));
    }

    #[test]
    fn parse_scalar_token_quoted_anchor_and_plain() {
        assert_eq!(
            parse_scalar_token(r#""hello""#).unwrap(),
            Value::String("hello".to_string())
        );
        assert_eq!(
            parse_scalar_token(r#""a\nb""#).unwrap(),
            Value::String("a\nb".to_string())
        );
        assert_eq!(
            parse_scalar_token("'it''s'").unwrap(),
            Value::String("it's".to_string())
        );
        // &锚点：忽略名字，递归解析其后的标量；无内容时为 Null。
        assert_eq!(
            parse_scalar_token("&anchor value").unwrap(),
            Value::String("value".to_string())
        );
        assert_eq!(parse_scalar_token("&anchor").unwrap(), Value::Null);
        // 兜底走普通标量强转。
        assert_eq!(parse_scalar_token("42").unwrap(), json!(42));
        assert_eq!(parse_scalar_token("true").unwrap(), Value::Bool(true));
    }

    #[test]
    fn parse_scalar_token_rejects_malformed_collections_and_quotes() {
        let e = parse_scalar_token("[1, 2").unwrap_err();
        assert!(e.contains("did not find expected ',' or ']'"), "{}", e);

        let e = parse_scalar_token("{a:1").unwrap_err();
        assert!(e.contains("did not find expected ',' or '}'"), "{}", e);

        let e = parse_scalar_token("{a 1}").unwrap_err();
        assert!(e.contains("did not find expected ':'"), "{}", e);

        let e = parse_scalar_token(r#""abc"#).unwrap_err();
        assert!(e.contains("unexpected end of stream"), "{}", e);

        let e = parse_scalar_token("'abc").unwrap_err();
        assert!(e.contains("unexpected end of stream"), "{}", e);
    }

    #[test]
    fn yaml_nested_block_seq_tail_diag_matches_go_yaml() {
        // 嵌套块序列：与项同缩进的 key 回到 `'-' indicator`（行号 -1）。
        for (src, line) in [("log:\n  - a\n  b: 1\n", 2), ("log:\n  - [1]\n  b: 1\n", 2)] {
            assert_eq!(
                yaml_to_json(src).unwrap_err(),
                format!("yaml: line {line}: did not find expected '-' indicator"),
                "输入: {src:?}"
            );
        }
        // 标量项之后更深缩进的 key：`mapping values`（行号即冲突行）。
        for src in ["log:\n  - 1\n    a: 1\n", "log:\n  - a\n   b: 1\n"] {
            assert_eq!(
                yaml_to_json(src).unwrap_err(),
                "yaml: line 3: mapping values are not allowed in this context",
                "输入: {src:?}"
            );
        }
        // 项内 mapping 与其子键、序列外层 mapping 的下一个键都不能误判。
        for good in [
            "inbounds:\n  - port: 1\n    protocol: socks\n  - port: 2\n",
            "log:\n  - a\noutbounds:\n  - protocol: freedom\n",
            "dns:\n  servers:\n    - 8.8.8.8\n  queryStrategy: UseIP\n",
        ] {
            assert!(yaml_to_json(good).is_ok(), "误判: {good:?}");
        }
    }

    #[test]
    fn yaml_seq_parent_same_indent_and_anchor_items() {
        // 父 key 与项同缩进（`a:` 后直接跟 `- x`）：同缩进的 key 是合法退出。
        for good in [
            "a:\n- |+\n  x\n\nb: 1\n",
            "x:\n- 1\ny: 2\n",
            "inbounds:\n  - &ib\n    port: 10800\n    protocol: socks\n",
        ] {
            assert!(yaml_to_json(good).is_ok(), "误判: {good:?}");
        }
        // 父 key 比项缩进浅时，同缩进的 key 仍是 `'-' indicator`。
        assert_eq!(
            yaml_to_json("log:\n  - a\n  b: 1\n").unwrap_err(),
            "yaml: line 2: did not find expected '-' indicator"
        );
        // 顶层序列没有父 key，同缩进的 key 一律报错。
        assert_eq!(
            yaml_to_json("- 1\nlog: x\n").unwrap_err(),
            "yaml: line 1: did not find expected '-' indicator"
        );
    }

    #[test]
    fn yaml_tag_anchor_before_extra_colon() {
        // tag/anchor 之后又冒出 `key:`：go-yaml 仍报 mapping values。
        for bad in [
            "a: !!merge <<: *x\n",
            "a: !!str b: c\n",
            "a: &x b: c\n",
            "a: !<tag:yaml.org,2002:str> b: c\n",
        ] {
            assert_eq!(
                yaml_to_json(bad).unwrap_err(),
                // 这条路径官方不带行号（yaml.v2 该分支直接返回 scanner 错误）。
                "yaml: mapping values are not allowed in this context",
                "输入: {bad:?}"
            );
        }
        // flow 集合或值在下一行的写法仍合法。
        for good in ["a: !!str {b: 1}\n", "a: !!str b\n", "a: &x\n  b: c\n"] {
            assert!(yaml_to_json(good).is_ok(), "误判: {good:?}");
        }
    }

    #[test]
    fn yaml_binary_tag_error_matches_go_yaml() {
        // 标准 base64：长度必须是 4 的倍数、只用 A-Za-z0-9+/=。
        for bad in [
            "a: !!binary \"###\"\n",
            "a: !!binary \"abc\"\n",
            "a: !!binary \"aGVsbG8\"\n",
            "a: !!binary \"a b\"\n",
        ] {
            assert_eq!(
                yaml_to_json(bad).unwrap_err(),
                "yaml: !!binary value contains invalid base64 data",
                "输入: {bad:?}"
            );
        }
        for good in ["a: !!binary \"aGVsbG8=\"\n", "a: !!binary \"\"\n"] {
            assert!(yaml_to_json(good).is_ok(), "误判: {good:?}");
        }
    }

    #[test]
    fn yaml_block_seq_tail_diag_matches_go_yaml() {
        // 不缩进的 mapping key：`'-' indicator`，行号为冲突行 - 1。
        for (src, line) in [
            ("- 1\nlog: x\n", 1),
            ("- 1\n- 2\nlog: x\n", 2),
            ("- 1\n\nlog: x\n", 2),
            ("- 1\nlog: x\n- 2\n", 1),
        ] {
            assert_eq!(
                yaml_to_json(src).unwrap_err(),
                format!("yaml: line {line}: did not find expected '-' indicator"),
                "输入: {src:?}"
            );
        }
        // 标量项之后更深缩进的 mapping key：`mapping values are not allowed`，行号为冲突行。
        for src in ["- 1\n  a: 1\n", "- a\n  b: 1\n  c: 2\n", "- 1\n  'q': 1\n"] {
            assert_eq!(
                yaml_to_json(src).unwrap_err(),
                "yaml: line 2: mapping values are not allowed in this context",
                "输入: {src:?}"
            );
        }
        // flow 集合项之后更深缩进的 mapping key 回到 `'-' indicator`。
        assert_eq!(
            yaml_to_json("- [1]\n  a: 1\n").unwrap_err(),
            "yaml: line 1: did not find expected '-' indicator"
        );
        // 不缩进的裸标量行：`could not find expected ':'`，行号为该行 +1。
        assert_eq!(
            yaml_to_json("- 1\nfoo\n").unwrap_err(),
            "yaml: line 3: could not find expected ':'"
        );
        assert_eq!(
            yaml_to_json("- 1\n- 2\nfoo\n").unwrap_err(),
            "yaml: line 4: could not find expected ':'"
        );
        // 项内 mapping、嵌套序列项、块标量项都不能误判。
        for good in [
            "- a: 1\n  b: 2\n",
            "- 1\n  - 2\n",
            "- |\n  text\n",
            "- 1\n  foo\n",
        ] {
            assert!(yaml_to_json(good).is_ok(), "误判: {good:?}");
        }
    }

    #[test]
    fn yaml_scalar_lex_diag_matches_go_yaml() {
        // 空 tag：`!!` 后没有后缀名。
        assert_eq!(
            yaml_to_json("log:\n  loglevel: !!\n").unwrap_err(),
            "yaml: line 2: did not find expected tag URI"
        );
        assert_eq!(
            yaml_to_json("k: !!\n").unwrap_err(),
            "yaml: did not find expected tag URI"
        );
        // 未知转义：不带具体字符；第 1 行不带行号，之后带。
        assert_eq!(
            yaml_to_json("key: \"\\q\"\n").unwrap_err(),
            "yaml: found unknown escape character"
        );
        assert_eq!(
            yaml_to_json("a: 1\nkey: \"\\z\"\n").unwrap_err(),
            "yaml: line 2: found unknown escape character"
        );
        // 十六进制位数不足或不是 hex。
        assert_eq!(
            yaml_to_json("a: 1\nk: \"\\xzz\"\n").unwrap_err(),
            "yaml: line 2: did not find expected hexdecimal number"
        );
        assert_eq!(
            yaml_to_json("k: \"\\u12\"\n").unwrap_err(),
            "yaml: did not find expected hexdecimal number"
        );
        // 字符串字面量与块标量体里的同一批字符是普通文本，不能误判。
        for good in [
            "a: 1\nk: \"ok!!\"\n",
            "a: 1\nk: 'a!!b'\n",
            "a: |\n  text !! here\n  quote \"\\q\"\n",
            "k: \"a\\\\q\"\n",
        ] {
            assert!(yaml_to_json(good).is_ok(), "误判: {good:?}");
        }
    }

    #[test]
    fn flow_unterminated_eof_error_matches_go_yaml() {
        // 期望「节点」时撞到行末：node content。
        for token in ["[", "[1,", "{", "[ ", "[1, "] {
            let e = parse_scalar_token(token).unwrap_err();
            assert!(
                e.contains("did not find expected node content"),
                "{token} → {e}"
            );
        }
        // 期望「分隔符/闭合符」时撞到行末：',' or ']' / '}'。
        for token in ["[1", "{b: 1", "[1 2", "{b: 1, c: 2"] {
            let e = parse_scalar_token(token).unwrap_err();
            let want = if token.starts_with('{') {
                "did not find expected ',' or '}'"
            } else {
                "did not find expected ',' or ']'"
            };
            assert!(e.contains(want), "{token} → {e}");
        }
    }

    #[test]
    fn flow_mapping_missing_comma_matches_go_yaml() {
        // 键值之间少了逗号：官方报 `did not find expected ',' or '}'`，行号指向键值行。
        let bad = [
            ("a: {b: 1\nc: 2\n", 1),
            ("a: {b: 1\nc: 2}\n", 1),
            ("a: {b: 1\n  c: 2}\n", 1),
        ];
        for (src, line) in bad {
            let e = yaml_to_json(src).unwrap_err();
            assert_eq!(
                e,
                format!("yaml: line {line}: did not find expected ',' or '}}'"),
                "输入: {src:?}"
            );
        }
        // 值折行与 flow sequence 折行都合法，不能误判。
        for good in ["a: {b: hello\n  world}\n", "a: [1\n2]\n", "a: {b: 1\n}\n"] {
            assert!(yaml_to_json(good).is_ok(), "误判: {good:?}");
        }
    }

    #[test]
    fn yaml_block_scalar_short_indent_matches_go() {
        // 块内容缩进确定后，缩进更浅又不是同级键的行：go-yaml 在最后一个内容行报错。
        assert_eq!(
            yaml_to_json("a: |\n  x\n b\n").unwrap_err(),
            "yaml: line 2: did not find expected key"
        );
        assert_eq!(
            yaml_to_json("a: |\n  x\n  y\n b\n").unwrap_err(),
            "yaml: line 3: did not find expected key"
        );
        assert_eq!(
            yaml_to_json("k: 1\na: |\n  x\n b\n").unwrap_err(),
            "yaml: line 3: did not find expected key"
        );
        assert_eq!(
            yaml_to_json("a: |\n    x\n  y\n").unwrap_err(),
            "yaml: line 2: did not find expected key"
        );
        // 同级键终止块是合法的（缩进回到块头列）。
        assert!(yaml_to_json("a: |\n  x\nb: 1\n").is_ok());
    }

    #[test]
    fn toml_inline_table_duplicate_keys_last_wins() {
        // 官方内联表重复键取后者覆盖，toml_edit 直接拒绝。
        let v = toml_to_json("a = {b = 1, b = 2}\n").unwrap();
        assert_eq!(v["a"]["b"], json!(2));
        let v = toml_to_json("x = {y = {z = 1, z = 2}, y2 = [1, 2]}\n").unwrap();
        assert_eq!(v["x"]["y"]["z"], json!(2));
        assert_eq!(v["x"]["y2"][1], json!(2));
        let v = toml_to_json("log = {loglevel = \"warning\", loglevel = \"debug\"}\n").unwrap();
        assert_eq!(v["log"]["loglevel"], json!("debug"));
        // 字符串里的逗号与花括号不参与切分。
        let v = toml_to_json("a = {b = \"x, y}\", b = \"z\"}\n").unwrap();
        assert_eq!(v["a"]["b"], json!("z"));
        // 顶层/跨行重复键仍按官方报错，不被「内联表去重」放过。
        assert_eq!(
            toml_to_json("a = {b = 1}\na = {b = 2}\n").unwrap_err(),
            "(2, 1): The following key was defined twice: a"
        );
    }

    #[test]
    fn toml_bare_date_day_overflow_matches_go() {
        // 日越界按该月实际天数判（含闰年），文案与列号同官方 time.Parse。
        for (src, want) in [
            (
                "d = 1979-02-30\n",
                "(1, 5): parsing time \"1979-02-30\": day out of range",
            ),
            (
                "d = 1979-04-31\n",
                "(1, 5): parsing time \"1979-04-31\": day out of range",
            ),
            (
                "d = 2000-02-30\n",
                "(1, 5): parsing time \"2000-02-30\": day out of range",
            ),
            (
                "d = 1900-02-29\n",
                "(1, 5): parsing time \"1900-02-29\": day out of range",
            ),
        ] {
            assert_eq!(toml_to_json(src).unwrap_err(), want, "输入: {src:?}");
        }
        // 闰年 2 月 29 日是合法日期，但裸日期过 map→JSON 一律报分隔符错误（列号指向值末字节）。
        assert_eq!(
            toml_to_json("d = 2000-02-29\n").unwrap_err(),
            "(1, 15): parsing error: incorrect date/time separation character: "
        );
    }

    #[test]
    fn yaml_block_indicator_errors_match_go() {
        // 指示符为 0：第 1 行不带行号，第 2 行起带。
        assert_eq!(
            yaml_to_json("a: |0\n  x\n").unwrap_err(),
            "yaml: found an indentation indicator equal to 0"
        );
        assert_eq!(
            yaml_to_json("a:\n  b: |0\n    x\n").unwrap_err(),
            "yaml: line 2: found an indentation indicator equal to 0"
        );
        // 其它非法指示符字符。
        for src in ["a: |10\n  x\n", "a: |x\n  x\n", "a: |1x\n  x\n"] {
            assert_eq!(
                yaml_to_json(src).unwrap_err(),
                "yaml: did not find expected comment or line break",
                "输入: {src:?}"
            );
        }
        // `|2` 与 `|2+` 都合法。
        assert!(yaml_to_json("a: |2\n   x\n").is_ok());
        assert!(yaml_to_json("a: |2+\n   x\n").is_ok());
    }

    #[test]
    fn yaml_extra_colon_in_value_matches_go() {
        // 值位置上又出现 `key: `：mapping values 诊断，行号同 scanner_error 口径。
        assert_eq!(
            yaml_to_json("a: b: c\n").unwrap_err(),
            "yaml: mapping values are not allowed in this context"
        );
        assert_eq!(
            yaml_to_json("a:\n  b: c: d\n").unwrap_err(),
            "yaml: line 2: mapping values are not allowed in this context"
        );
        assert_eq!(
            yaml_to_json("a: <<: 1\n").unwrap_err(),
            "yaml: mapping values are not allowed in this context"
        );
        // flow 集合、引号值、URL 里的冒号都不是 mapping value。
        assert!(yaml_to_json("a: http://x\n").is_ok());
        assert!(yaml_to_json("a: \"x: y\"\n").is_ok());
        let e = yaml_to_json("x: {[a]: 1}\n").unwrap_err();
        assert!(!e.contains("mapping values"), "{e}");
    }

    #[test]
    fn split_flow_respects_quotes_and_nested_depth() {
        assert_eq!(split_flow("a, b, c").unwrap(), vec!["a", "b", "c"]);
        // 嵌套方括号内的逗号不切分。
        assert_eq!(
            split_flow("a, [1, 2], b").unwrap(),
            vec!["a", "[1, 2]", "b"]
        );
        // 引号内逗号不切分。
        assert_eq!(split_flow(r#""x, y", z"#).unwrap(), vec![r#""x, y""#, "z"]);
        assert_eq!(split_flow("{}").unwrap(), vec!["{}"]);
        // 尾逗号产生空项，由调用方跳过。
        assert_eq!(split_flow("a,").unwrap(), vec!["a", ""]);
    }

    #[test]
    fn yaml_key_unescapes_quoted_keys() {
        assert_eq!(yaml_key("tag").unwrap(), "tag");
        assert_eq!(yaml_key("  tag  ").unwrap(), "tag");
        assert_eq!(yaml_key(r#""a b""#).unwrap(), "a b");
        assert_eq!(yaml_key("'a''b'").unwrap(), "a'b");
        assert_eq!(yaml_key(r#""a\"b""#).unwrap(), "a\"b");
    }
}

#[cfg(test)]
mod configfmt_toml_json_gap_tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn toml_number_coerces_integral_and_keeps_float_or_null() {
        // 整数浮点（含负数与 2^53 边界）转 i64。
        assert_eq!(toml_number(42.0), json!(42));
        assert_eq!(toml_number(-7.0), json!(-7));
        assert_eq!(
            toml_number(9.007199254740992e15),
            json!(9007199254740992i64)
        );
        // 非整数保留 f64 Number。
        assert_eq!(toml_number(3.5), json!(3.5));
        // 超过 2^53 的整数值不转 i64，保留浮点表示。
        let big = toml_number(1e16);
        assert_eq!(big.as_f64(), Some(1e16));
        assert!(big.as_i64().is_none());
        // 非有限值无法序列化为 JSON Number，回落 Null。
        assert_eq!(toml_number(f64::INFINITY), Value::Null);
        assert_eq!(toml_number(f64::NEG_INFINITY), Value::Null);
        assert_eq!(toml_number(f64::NAN), Value::Null);
    }

    #[test]
    fn toml_to_json_covers_bool_datetime_inline_table_and_float_array() {
        let text = "\
flag = true
ratio = 3.5
when = 2024-01-02T03:04:05Z
nums = [1.5, 2.5]
inline = { x = 1, y = \"two\" }

[sub]
enabled = false
";
        let v = toml_to_json(text).unwrap();
        assert_eq!(v["flag"], Value::Bool(true));
        assert_eq!(v["ratio"], json!(3.5));
        // datetime 按 RFC3339 字符串输出（具体小数秒格式随 time crate，只校验前缀）。
        let when = v["when"].as_str().expect("datetime 应为字符串");
        assert!(when.starts_with("2024-01-02T03:04:05"), "{when}");
        assert_eq!(v["nums"][0], json!(1.5));
        assert_eq!(v["nums"][1], json!(2.5));
        // 行内表走 InlineTable 分支。
        assert_eq!(v["inline"]["x"], json!(1));
        assert_eq!(v["inline"]["y"], Value::String("two".to_string()));
        // 独立 table 内的 bool。
        assert_eq!(v["sub"]["enabled"], Value::Bool(false));
    }
}

#[cfg(test)]
mod configfmt_yaml_node_gap_tests {
    use super::*;
    use serde_json::Value;

    fn yaml_err(text: &str) -> String {
        match yaml_to_json(text) {
            Err(e) => e,
            Ok(_) => panic!("expected yaml error for {text}"),
        }
    }

    #[test]
    fn yaml_to_json_resolves_anchors_aliases_and_merge_keys() {
        // `&name` 定义 → `*name` 引用 → `<<: *name` 合并；显式键优先，多来源先到先得。
        let v = yaml_to_json(
            "base: &b\n  port: 10800\n  protocol: socks\ninbounds:\n  - <<: *b\n    tag: in\n",
        )
        .unwrap();
        let ib = &v["inbounds"][0];
        assert_eq!(ib["port"], serde_json::json!(10800));
        assert_eq!(ib["protocol"], "socks");
        assert_eq!(ib["tag"], "in");

        // 标量锚点 + 别名
        let v = yaml_to_json("a: &x 5\nb: *x\n").unwrap();
        assert_eq!(v["b"], serde_json::json!(5));

        // flow 序列里的多个别名，先到先得
        let v =
            yaml_to_json("b1: &b1\n  port: 1\nb2: &b2\n  port: 2\ninbounds:\n  - <<: [*b1, *b2]\n")
                .unwrap();
        assert_eq!(v["inbounds"][0]["port"], serde_json::json!(1));

        // 显式键优先于 merge
        let v = yaml_to_json("b: &b\n  port: 1\ninbounds:\n  - <<: *b\n    port: 9\n").unwrap();
        assert_eq!(v["inbounds"][0]["port"], serde_json::json!(9));

        // 未知别名按 go-yaml 文案报错
        let e = yaml_to_json("a: *nope\n").unwrap_err();
        assert!(e.contains("unknown anchor 'nope' referenced"), "{e}");
    }

    #[test]
    fn yaml_to_json_rejects_bad_dash_continuation_indent() {
        // `- protocol: x` 首键在第 4 列，续行只缩进 1 列落在非法区间。
        let e = yaml_err("items:\n- protocol: x\n bad: y\n");
        assert!(e.contains("did not find expected '-' indicator"), "{}", e);
    }

    #[test]
    fn yaml_to_json_rejects_unexpected_indent_and_missing_colon() {
        // 标量键之后出现更深缩进的行：意外的 key 缩进。
        let e = yaml_err("a: 1\n  b: 2\n");
        assert!(
            e.contains("mapping values are not allowed in this context"),
            "{}",
            e
        );

        // 映射块里出现无冒号的非序列行。
        let e = yaml_err("a: 1\nbareline\n");
        assert!(e.contains("could not find expected ':'"), "{}", e);
    }

    #[test]
    fn tag_directive_expands_handles() {
        // `%TAG !e! <prefix>` 声明后，`!e!foo` 按未知 tag 字符串化（官方 `"bar"`）。
        let v =
            yaml_to_json("%TAG !e! tag:example.com,2000:app/\n---\nlog: {loglevel: !e!foo bar}\n")
                .unwrap();
        assert_eq!(v["log"]["loglevel"], "bar");
        // `%TAG !! tag:yaml.org,2002:` 下 `!!str` 仍是标准类型 tag。
        let v =
            yaml_to_json("%TAG !! tag:yaml.org,2002:\n---\nlog: {loglevel: !!str 5}\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "5");
        // 本地前缀 `!m!` → `!my-` 的展开也按字符串化处理。
        let v = yaml_to_json("%TAG !m! !my-\n---\nlog: {loglevel: !m!tag x}\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "x");
        // 未声明的 handle：官方 `found undefined tag handle`，行号报在上一行。
        assert_eq!(yaml_err("a: !e!x\n"), "yaml: found undefined tag handle");
        assert_eq!(
            yaml_err("a: 1\nb: !e!x\n"),
            "yaml: line 1: found undefined tag handle"
        );
    }

    fn yaml_to_json_folds_multiline_flow_collections() {
        // 值以 `[`/`{` 起头时跨行拼接，与官方 go-yaml 的 flow 集合语义一致。
        let v = yaml_to_json("log: {\n  loglevel: warning\n}\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "warning");
        let v = yaml_to_json("a: [\n  1,\n  2\n]\n").unwrap();
        assert_eq!(v["a"][1], 2);
        let v = yaml_to_json("inbounds: [\n  {protocol: socks}\n]\n").unwrap();
        assert_eq!(v["inbounds"][0]["protocol"], "socks");
        // 尾逗号在 flow 集合里合法，不会产生空元素。
        let v = yaml_to_json("log: {\n  loglevel: warning,\n}\n").unwrap();
        assert_eq!(v["log"]["loglevel"], "warning");
        // 未闭合时报末行行号（官方 `line 3`）。
        assert_eq!(
            yaml_err("log: {\n  loglevel: warning\n"),
            "yaml: line 2: did not find expected ',' or '}'"
        );
    }

    fn yaml_to_json_parses_folded_and_stripped_block_scalars() {
        // `>` 折叠：换行变空格，末尾补一个换行。
        let v = yaml_to_json("a: >\n  line1\n  line2\n").unwrap();
        assert_eq!(v["a"], Value::String("line1 line2\n".to_string()));

        // `|-` 字面量：保留换行但去掉末尾换行。
        let v = yaml_to_json("a: |-\n  line1\n  line2\n").unwrap();
        assert_eq!(v["a"], Value::String("line1\nline2".to_string()));
    }

    #[test]
    fn yaml_to_json_empty_dash_item_is_null() {
        let v = yaml_to_json("items:\n-\n").unwrap();
        assert_eq!(v["items"][0], Value::Null);
    }
}

// ================================================================ TOML → JSON 转换（BJ-5）

#[cfg(test)]
mod toml_to_json_tests {
    use super::*;
    use serde_json::json;

    fn toml_doc(text: &str) -> toml_edit::DocumentMut {
        text.parse::<toml_edit::DocumentMut>().unwrap()
    }

    #[test]
    fn scalar_collections_and_tables() {
        let doc = toml_doc(
            "s = \"x\"\n\
             i = 7\n\
             neg = -3\n\
             f = 1.5\n\
             b = true\n\
             arr = [1, 2]\n\
             inline = { a = 1 }\n\
             [sub]\n\
             k = \"v\"\n\
             [[tab]]\n\
             n = 1\n\
             [[tab]]\n\
             n = 2\n",
        );
        let v = toml_table_to_json(doc.as_table());
        assert_eq!(
            v,
            json!({
                "s": "x",
                "i": 7,
                "neg": -3,
                "f": 1.5,
                "b": true,
                "arr": [1, 2],
                "inline": {"a": 1},
                "sub": {"k": "v"},
                "tab": [{"n": 1}, {"n": 2}]
            }),
            "标量、数组、内联表、子表、表数组都要落到对应 JSON 形态"
        );
    }

    #[test]
    fn datetime_becomes_rfc3339_string() {
        let doc = toml_doc("dt = 1979-05-27T07:32:00Z\n");
        let v = toml_table_to_json(doc.as_table());
        let text = v["dt"].as_str().expect("时间必须是字符串");
        assert!(text.starts_with("1979-05-27"), "{text}");
        assert!(text.contains("07:32:00"), "{text}");
    }

    #[test]
    fn nested_arrays_keep_shape() {
        let doc = toml_doc("m = [[1, 2], [3]]\n");
        let v = toml_table_to_json(doc.as_table());
        assert_eq!(v["m"], json!([[1, 2], [3]]));
    }

    #[test]
    fn empty_table_is_empty_object() {
        let doc = toml_doc("[empty]\n");
        let v = toml_table_to_json(doc.as_table());
        assert_eq!(v, json!({"empty": {}}));
    }

    #[test]
    fn get_ci_is_case_insensitive() {
        let m = match json!({"LogLevel": "warn", "Tag": "t"}) {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        assert_eq!(
            get_ci(&m, "logLevel").and_then(|v| v.as_str()),
            Some("warn")
        );
        assert_eq!(
            get_ci(&m, "LOGLEVEL").and_then(|v| v.as_str()),
            Some("warn")
        );
        assert_eq!(get_ci(&m, "tag").and_then(|v| v.as_str()), Some("t"));
        assert!(get_ci(&m, "missing").is_none());
        // 精确命中的键优先于大小写匹配。
        let m2 = match json!({"a": 1, "A": 2}) {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        assert_eq!(get_ci(&m2, "a"), Some(&json!(1)));
    }

    #[test]
    fn tag_of_reads_case_insensitive_string_tag() {
        assert_eq!(tag_of(&json!({"tag": "out-1"})), "out-1");
        assert_eq!(tag_of(&json!({"TAG": "out-2"})), "out-2");
        assert_eq!(tag_of(&json!({"tag": 7})), "", "非字符串给空串");
        assert_eq!(tag_of(&json!({})), "");
        assert_eq!(tag_of(&json!(1)), "");
    }
}

#[cfg(test)]
mod configfmt_toml_error_gap_tests {
    use super::*;

    fn err(src: &str) -> String {
        match toml_to_json(src) {
            Err(e) => e,
            Ok(_) => panic!("期望解析失败：{src}"),
        }
    }

    /// TOML 语法错的文案与坐标需与官方 pelletier/go-toml/v2 逐字符一致。
    #[test]
    fn toml_error_text_matches_go_toml_wording() {
        let cases: &[(&str, &str)] = &[
            (
                "[[outbounds]\nprotocol = \"freedom\"",
                "(1, 12): was expecting token [[, but got unclosed table array key instead",
            ),
            (
                "[log\nloglevel = \"warning\"",
                "(1, 2): unexpected token unclosed table key, was expecting a table key",
            ),
            ("key =", "(1, 6): expecting a value"),
            ("a = 1\nb = 2\nc = \n", "(4, 1): expecting a value"),
            ("a = 1\nb = 2\nc = ", "(3, 5): expecting a value"),
            ("= 1", "(1, 1): unexpected token ="),
            ("a = [1,2", "(1, 9): unterminated array"),
            ("a = {b = 1", "(1, 11): unterminated inline table"),
            ("key = \"unclosed", "(1, 8): unclosed string"),
            (
                "a = \"x\nb = 2\n",
                "(1, 6): unescaped control character U+000A",
            ),
            ("a = 'abc", "(1, 6): unclosed string"),
            ("a = \"\"\"abc", "(1, 8): unclosed string"),
            ("a = \"\"\"abc\nb = 2\n", "(1, 8): unclosed string"),
            (
                "a = 2026-13-01",
                "(1, 5): parsing time \"2026-13-01\": month out of range",
            ),
            (
                "a = 25:00:00",
                "(1, 5): parsing time \"25:00:00\": hour out of range",
            ),
            ("a = tru", "(1, 5): no value can start with t"),
            ("[a]\nb = 1\n[a]\n", "(3, 2): duplicated tables"),
            // 值位置上的非法起始字符：官方按「无法开始新值」报，坐标指向该字符。
            ("a = @", "(1, 5): no value can start with @"),
            ("a = [1, @]", "(1, 9): no value can start with @"),
            ("a = {b = 1, c = @}", "(1, 17): no value can start with @"),
            ("a=@", "(1, 3): no value can start with @"),
            ("a = [b = 2]", "(1, 6): no value can start with b"),
            ("a = [abc]", "(1, 6): no value can start with a"),
            ("a = [_,1]", "(1, 6): no value can start with _"),
            (
                "a = truex",
                "(1, 9): parsing error: no value can start with x",
            ),
            (
                "a = \"x\"@",
                "(1, 8): parsing error: no value can start with @",
            ),
            ("a = .", "(1, 5): cannot start float with a dot"),
            (
                "a = =",
                "(1, 5): cannot have multiple equals for the same key",
            ),
            ("a = ]", "unhandled token: \"]\""),
            ("a = [1 2]", "(1, 8): missing comma"),
            ("a = [1 @]", "(1, 8): missing comma"),
            (
                "a = {b = 1 c = 2}",
                "(1, 12): unexpected token type in inline table: no value can start with c",
            ),
            (
                "a = {b = 1, c}",
                "(1, 13): unexpected token type in inline table: keys cannot contain } character",
            ),
            (
                "a = {,}",
                "(1, 6): unexpected token type in inline table: keys cannot contain , character",
            ),
            // 未闭合结构的位置都落在 EOF 上。
            ("a = [1,2\n", "(2, 1): unterminated array"),
            ("a = [\n1,\n", "(3, 1): unterminated array"),
            ("a = {b = 1\n", "(2, 1): unterminated inline table"),
            (
                "a = {b = 1\nc = 2\n",
                "(2, 1): comma expected between fields in inline table",
            ),
            ("a = #c\n", "(2, 1): expecting a value"),
        ];
        for (src, want) in cases {
            assert_eq!(&err(src), want, "源码={src:?}");
        }
    }
}

#[cfg(test)]
mod configfmt_key_order_gap_tests {
    use super::*;

    /// yaml/toml 转 json 后，每层对象的键按字节序（官方 `map[string]interface{}` →
    /// `json.Marshal` 的行为），`-dump` 的 raw 子树键序即由此决定。
    #[test]
    fn yaml_and_toml_exports_sort_object_keys() {
        let v = yaml_to_json("b: 1\na:\n  d: 2\n  c: 3\n").unwrap();
        assert_eq!(v.to_string(), r#"{"a":{"c":3,"d":2},"b":1}"#);
        let v = toml_to_json("[t]\ny = 1\nx = 2\n").unwrap();
        assert_eq!(v.to_string(), r#"{"t":{"x":2,"y":1}}"#);
        // `-format yaml` 吃 JSON 文本时同样走 map 序列化，键也重排。
        let v = yaml_to_json("{\"b\":{\"d\":1,\"c\":2}}").unwrap();
        assert_eq!(v.to_string(), r#"{"b":{"c":2,"d":1}}"#);
        // 数组保持原序。
        let v = yaml_to_json("l:\n  - b: 1\n    a: 2\n").unwrap();
        assert_eq!(v.to_string(), r#"{"l":[{"a":2,"b":1}]}"#);
    }
}

#[cfg(test)]
mod configfmt_non_utf8_gap_tests {
    use super::*;

    fn err(raw: &[u8]) -> String {
        json_non_utf8_error(raw, "json").unwrap_or_default()
    }

    /// 非法 UTF-8 字节按原始字节报错，限定语由前缀的 JSON 状态决定（Go scanner 口径）。
    #[test]
    fn json_non_utf8_error_matches_go_scanner_phrases() {
        assert_eq!(
            err(b"\xff"),
            "infra/conf/serial: failed to read config file > invalid character '\\xff' looking for beginning of value"
        );
        assert_eq!(
            err(b"{\"a\":\xff}"),
            "infra/conf/serial: failed to read config file at line 1 char 6 > invalid character '\\xff' looking for beginning of value"
        );
        assert_eq!(
            err(b"{\"a\":1\xff}"),
            "infra/conf/serial: failed to read config file at line 1 char 7 > invalid character '\\xff' after object key:value pair"
        );
        assert_eq!(
            err(b"[1\xff]"),
            "infra/conf/serial: failed to read config file at line 1 char 3 > invalid character '\\xff' after array element"
        );
        assert_eq!(
            err(b"{\n\"a\":1,\n\xff}"),
            "infra/conf/serial: failed to read config file at line 3 char 1 > invalid character '\\xff' looking for beginning of object key string"
        );
        assert_eq!(
            err(b"{\"a\"\xff}"),
            "infra/conf/serial: failed to read config file at line 1 char 5 > invalid character '\\xff' after object key"
        );
        // 字符串字面量内的非法字节官方接受；尾部垃圾也不校验。
        assert!(json_non_utf8_error(b"{\"a\":\"\xff\"}", "json").is_none());
        assert!(json_non_utf8_error(b"{\"a\":1}\xff", "json").is_none());
        assert!(json_non_utf8_error(b"{\"a\":1}", "json").is_none());
    }
}

#[cfg(test)]
mod configfmt_yaml_utf8_gap_tests {
    use super::*;

    /// go-yaml 的 UTF-8 校验：按首字节定宽，逐段检查续字节 / 最小长度 / 代理区。
    #[test]
    fn yaml_utf8_error_follows_go_yaml_rules() {
        assert_eq!(
            yaml_utf8_error(b"key: \xff\n"),
            Some("invalid leading UTF-8 octet")
        );
        assert_eq!(
            yaml_utf8_error(b"key: \x80\n"),
            Some("invalid leading UTF-8 octet")
        );
        assert_eq!(
            yaml_utf8_error(b"key: \xc3\n"),
            Some("invalid trailing UTF-8 octet")
        );
        assert_eq!(
            yaml_utf8_error(b"key: \xe4\xb8\n"),
            Some("invalid trailing UTF-8 octet")
        );
        assert_eq!(
            yaml_utf8_error(b"key: \xc0\x80\n"),
            Some("invalid length of a UTF-8 sequence")
        );
        assert_eq!(
            yaml_utf8_error(b"key: \xed\xa0\x80\n"),
            Some("invalid Unicode character")
        );
        assert_eq!(
            yaml_utf8_error(b"key: v\xf5\n"),
            Some("incomplete UTF-8 octet sequence")
        );
        // 合法多字节（中文、U+FFFD）与纯 ASCII 不报错。
        assert_eq!(yaml_utf8_error("key: 中文\n".as_bytes()), None);
        assert_eq!(yaml_utf8_error(b"key: \xef\xbf\xbd\n"), None);
        assert_eq!(yaml_utf8_error(b"key: 1\n"), None);
    }
}

#[cfg(test)]
mod configfmt_jsonc_comment_gap_tests {
    use super::*;

    /// 只有注释（或注释 + 空白）时官方 `json.Decoder` 读到流结束报 `EOF`，
    /// 不能当成空配置 `{}` 放行。
    #[test]
    fn only_comments_report_eof() {
        for body in [
            "// c\n",
            "// c",
            "/* c */",
            "/* c */\n",
            "# c\n",
            "// c\n\n  \n",
        ] {
            let e = match decode_json_text(body) {
                Ok(v) => panic!("{body:?} 不应通过：{v}"),
                Err(e) => e,
            };
            assert!(
                e.ends_with("failed to read config file > EOF"),
                "{body:?} -> {e}"
            );
        }
        // 空文件与纯空白同一口径。
        assert!(decode_json_text("").unwrap_err().ends_with("> EOF"));
        assert!(decode_json_text("  \n").unwrap_err().ends_with("> EOF"));
    }

    /// 非法 UTF-8 的位置串按**剥注释后**的字节算（官方 `DecodeJSONConfig` 的
    /// TeeReader 记录的就是剥注释后的流）；注释把它们自己剥掉后位置前移。
    #[test]
    fn non_utf8_position_uses_stripped_bytes() {
        let msg = json_non_utf8_error(b"{\"a\" /* x */ :\xff}", "json").unwrap();
        assert!(
            msg.ends_with(
                "at line 1 char 8 > invalid character '\\xff' looking for beginning of value"
            ),
            "{msg}"
        );
        // 注释里的非法字节会被剥掉，官方整体判 OK。
        assert_eq!(json_non_utf8_error(b"// \xff\n{\"a\":1}", "json"), None);
        // 尾部注释之后的非法字节：前缀已是完整值，官方不校验尾部垃圾。
        assert_eq!(json_non_utf8_error(b"{\"a\":1}\n// c\n\xff", "json"), None);
        // 前缀本身已有语法错时语法错优先，这里不插手（交给正常解析路径）。
        assert_eq!(
            json_non_utf8_error(b"{\n// c\n\"a\": 1,\n// d\n}\n\xff", "json"),
            None
        );
        // 已知前导字节的常规情形仍按行内偏移报。
        let msg = json_non_utf8_error(b"// c\n{\"a\":\xff}", "json").unwrap();
        assert!(msg.contains("at line 2 char 6"), "{msg}");
    }

    /// BOM 出现在首个 token 位置：剥注释后仍有内容才带 `line 1 char 3`。
    #[test]
    fn bom_only_or_with_comment() {
        let e = decode_json_text("\u{feff}// c\n").unwrap_err();
        assert!(
            e.contains("failed to read config file at line 1 char 3"),
            "{e}"
        );
        let e = decode_json_text("\u{feff}").unwrap_err();
        assert!(
            e.contains("failed to read config file > invalid character '\\ufeff'"),
            "{e}"
        );
    }
}

#[cfg(test)]
mod configfmt_yaml_scalar_gap_tests {
    use super::*;

    /// 首节点是标量时，后续行按 plain scalar 折叠成一条字符串（换行 → 空格）。
    #[test]
    fn plain_scalar_multiline_folds_to_string() {
        assert_eq!(
            yaml_to_json("plain text\nsecond line\n").unwrap(),
            Value::String("plain text second line".into())
        );
        // JSONC 注释行 + JSON 正文在 YAML 里是一个标量，不是一份配置。
        assert_eq!(
            yaml_to_json("// c\n{\"log\":1}\n").unwrap(),
            Value::String("// c {\"log\":1}".into())
        );
    }

    /// go-yaml 的诊断行号：缺冒号报到「错误行 + 1」，mapping values 与 flow 用当行。
    #[test]
    fn yaml_diagnostics_follow_go_yaml_lines() {
        assert_eq!(
            yaml_to_json("log:\n  loglevel: warning\n  bad\n").unwrap_err(),
            "yaml: line 4: could not find expected ':'"
        );
        assert_eq!(
            yaml_to_json("a: 1\nb\nc: 2\n").unwrap_err(),
            "yaml: line 3: could not find expected ':'"
        );
        assert_eq!(
            yaml_to_json("log:\n  a\n  b: 1\n").unwrap_err(),
            "yaml: line 3: mapping values are not allowed in this context"
        );
        assert_eq!(
            yaml_to_json("[bad\n").unwrap_err(),
            "yaml: line 1: did not find expected ',' or ']'"
        );
    }

    /// plain scalar 的缩进续行按空格折叠进上一个值（go-yaml 的 flow scalar 语义）。
    #[test]
    fn inline_scalar_folds_indented_continuation() {
        let v = yaml_to_json("log:\n  loglevel: a\n    b\n").unwrap();
        assert_eq!(v["log"]["loglevel"], Value::String("a b".into()));
    }

    /// mapping 里冒出序列项：报「冲突行的前一源行」`did not find expected key`。
    #[test]
    fn seq_item_inside_mapping_reports_previous_line() {
        assert_eq!(
            yaml_to_json("a: 1\n- c\n").unwrap_err(),
            "yaml: line 1: did not find expected key"
        );
        assert_eq!(
            yaml_to_json("a:\n  b: 1\n- c\n").unwrap_err(),
            "yaml: line 2: did not find expected key"
        );
        assert_eq!(
            yaml_to_json("a: 1\n\nb: 2\n- c\n").unwrap_err(),
            "yaml: line 3: did not find expected key"
        );
    }

    /// `...` 结束第一个文档，之后字节全部忽略；隐式空文档遇到它报 node content。
    #[test]
    fn end_marker_truncates_and_implicit_empty_doc_errors() {
        assert_eq!(
            yaml_to_json("a: 1\n...\n[bad\n").unwrap().get("a"),
            Some(&Value::from(1))
        );
        assert_eq!(
            yaml_to_json("# c\n...\n").unwrap_err(),
            "yaml: line 1: did not find expected node content"
        );
        assert_eq!(
            yaml_to_json("...\n").unwrap_err(),
            "yaml: did not find expected node content"
        );
        // 显式 `---` 开头的空文档合法。
        assert!(yaml_to_json("---\n...\n").is_ok());
        // 指令 + 空正文 + 结束符：官方 dump 是 `{}`。
        assert_eq!(
            yaml_to_json("%YAML 1.1\n---\n...\n  a: 1\n    b: 2\n").unwrap(),
            Value::Null
        );
    }

    /// `%YAML` 指令只接受 1.1，其余版本 go-yaml 报 incompatible。
    #[test]
    fn yaml_directive_version_must_be_11() {
        assert!(yaml_to_json("%YAML 1.1\n---\na: 1\n").is_ok());
        assert_eq!(
            yaml_to_json("%YAML 1.2\n---\na: 1\n").unwrap_err(),
            "yaml: found incompatible YAML document"
        );
        assert_eq!(
            yaml_to_json("%YAML 1.3\n---\na: 1\n").unwrap_err(),
            "yaml: found incompatible YAML document"
        );
    }
}

#[cfg(test)]
mod configfmt_yaml_tag_gap_tests {
    use super::*;

    fn pv(t: &str) -> Result<Value, String> {
        parse_value_token(t, &YAnchors::new())
    }

    /// 显式 tag：go-yaml 按 tag 转类型，未知 tag 忽略后照常解析。
    #[test]
    fn explicit_tags_follow_go_yaml() {
        assert_eq!(pv("!!str 5").unwrap(), Value::String("5".into()));
        assert_eq!(
            pv("!!str warning").unwrap(),
            Value::String("warning".into())
        );
        assert_eq!(pv("!!str \"5\"").unwrap(), Value::String("5".into()));
        assert_eq!(pv("!!int 5").unwrap(), Value::from(5));
        assert_eq!(pv("!!int \"5\"").unwrap(), Value::from(5));
        assert_eq!(pv("!!bool true").unwrap(), Value::Bool(true));
        assert_eq!(pv("!!bool \"false\"").unwrap(), Value::Bool(false));
        assert_eq!(pv("!!null").unwrap(), Value::Null);
        assert_eq!(pv("!!null x").unwrap(), Value::Null);
        assert_eq!(pv("!foo bar").unwrap(), Value::String("bar".into()));
        // 块标量头指示符：`+`/`-` 与缩进数字可任意顺序。
        assert_eq!(
            parse_block_indicator("|"),
            Some((false, false, false, None))
        );
        assert_eq!(
            parse_block_indicator("|2"),
            Some((false, false, false, Some(2)))
        );
        assert_eq!(parse_block_indicator(">-"), Some((true, true, false, None)));
        assert_eq!(
            parse_block_indicator("|+2"),
            Some((false, false, true, Some(2)))
        );
        assert_eq!(
            parse_block_indicator("|2-"),
            Some((false, true, false, Some(2)))
        );
        assert_eq!(parse_block_indicator("+2|"), None);
        assert_eq!(parse_block_indicator("|x"), None);
        // `!!binary`：解出字节后按字符串落地。
        assert_eq!(
            pv("!!binary d2FybmluZw==").unwrap(),
            Value::String("warning".into())
        );
        // tag 与 anchor 可任意顺序。
        assert_eq!(split_tag_prefix("!!str &x 5").0.as_deref(), Some("str"));
        // 单感叹号 tag 不是标准命名空间，带 `!` 前缀返回以示区别。
        assert_eq!(split_tag_prefix("!foo bar").0.as_deref(), Some("!foo"));
        assert_eq!(
            split_tag_prefix("!<verbatim> x").0.as_deref(),
            Some("!<verbatim>")
        );
        assert_eq!(split_tag_prefix("plain").0, None);
        // `!!float` 整数值按 Go `json.Marshal(float64)` 输出为整数形态。
        assert_eq!(pv("!!float 1").unwrap(), Value::from(1));
        assert_eq!(pv("!!float 1.5").unwrap().as_f64(), Some(1.5));
    }

    fn j(t: &str) -> Value {
        yaml_to_json(t).expect("应能解码")
    }

    /// 逐字 tag：标准 yaml.org URI 映射短名并按类型解析，其它一律字符串化。
    #[test]
    fn verbatim_and_unknown_tags_stringify() {
        assert_eq!(
            pv("!<tag:yaml.org,2002:str> 5").unwrap(),
            Value::String("5".into())
        );
        assert_eq!(pv("!<tag:yaml.org,2002:int> 5").unwrap(), Value::from(5));
        assert_eq!(
            pv("!<tag:yaml.org,2002:bool> true").unwrap(),
            Value::Bool(true)
        );
        assert_eq!(pv("!<x> 5").unwrap(), Value::String("5".into()));
        assert_eq!(pv("!foo 5").unwrap(), Value::String("5".into()));
        assert_eq!(pv("!foo bar").unwrap(), Value::String("bar".into()));
        assert_eq!(
            split_tag_prefix("!<tag:yaml.org,2002:float>").0.as_deref(),
            Some("float")
        );
        assert_eq!(split_tag_prefix("!<x> 1").0.as_deref(), Some("!<x>"));
    }

    /// 显式键 `? key`：值取紧随的 `: value` 行，缺省为 null。
    #[test]
    fn explicit_key_form_decodes_like_go_yaml() {
        assert_eq!(
            yaml_to_json("? a\n: 1\n").unwrap(),
            serde_json::json!({"a": 1})
        );
        assert_eq!(
            yaml_to_json("? a\n").unwrap(),
            serde_json::json!({"a": null})
        );
        assert_eq!(
            yaml_to_json("? a\n: 1\nb: 2\n").unwrap(),
            serde_json::json!({"a": 1, "b": 2})
        );
    }

    /// 块标量：`#` 在内容里是字面量、空行属内容，尾部按 clip/strip/keep 收口。
    #[test]
    fn block_scalar_chomp_and_literal_hash() {
        let lv = |t: &str| {
            yaml_to_json(t).unwrap()["log"]["loglevel"]
                .as_str()
                .unwrap_or("")
                .to_string()
        };
        assert_eq!(lv("log:\n  loglevel: |\n    a\n\n"), "a\n");
        assert_eq!(lv("log:\n  loglevel: |+\n    a\n\n"), "a\n\n");
        assert_eq!(lv("log:\n  loglevel: |+\n    a\n\n\n"), "a\n\n\n");
        assert_eq!(lv("log:\n  loglevel: |-\n    a\n\n"), "a");
        assert_eq!(lv("log:\n  loglevel: |\n    a\n\n    b\n"), "a\n\nb\n");
        assert_eq!(lv("log:\n  loglevel: |\n    # c\n"), "# c\n");
        assert_eq!(lv("log:\n  loglevel: |\n    a  # tail\n"), "a  # tail\n");
    }

    /// 多文档：`Unmarshal` 只取第一个文档，第二个 `---` 之后全部忽略。
    #[test]
    fn only_first_document_is_decoded() {
        assert_eq!(
            j("log:\n  loglevel: warning\n---\nlog: 1\n")["log"]["loglevel"],
            Value::String("warning".into())
        );
        // 第二个文档即使语法坏掉也不影响。
        assert_eq!(
            j("---\nlog:\n  loglevel: warning\n---\n[bad\n")["log"]["loglevel"],
            Value::String("warning".into())
        );
    }
}

#[cfg(test)]
mod configfmt_toml_misplaced_gap_tests {
    use super::*;

    /// 值后多余 token 的 kind 映射（官方 pelletier/go-toml/v2 的 token 名）。
    #[test]
    fn misplaced_token_kinds_match_go_toml() {
        assert_eq!(toml_misplaced_desc("2"), ("Integer".to_string(), false));
        assert_eq!(toml_misplaced_desc("+5"), ("Integer".to_string(), false));
        assert_eq!(toml_misplaced_desc("0x10"), ("Integer".to_string(), false));
        assert_eq!(toml_misplaced_desc("1.5"), ("Float".to_string(), false));
        assert_eq!(toml_misplaced_desc("1e5"), ("Float".to_string(), false));
        assert_eq!(toml_misplaced_desc("\"x\""), ("String".to_string(), true));
        assert_eq!(
            toml_misplaced_desc("'\u{27}'\u{27}x'\u{27}'\u{27}"),
            ("String".to_string(), true)
        );
        assert_eq!(toml_misplaced_desc("true"), ("True".to_string(), false));
        assert_eq!(toml_misplaced_desc("false"), ("False".to_string(), false));
        assert_eq!(toml_misplaced_desc("inf"), ("Inf".to_string(), false));
        assert_eq!(toml_misplaced_desc("-inf"), ("Inf".to_string(), false));
        assert_eq!(toml_misplaced_desc("nan"), ("NaN".to_string(), false));
        // 日期/时间一律在日期前缀处停下（把 `T07:32:00` 当后续内容）。
        assert_eq!(
            toml_misplaced_desc("1979-05-27T07:32:00Z"),
            ("LocalDate".to_string(), false)
        );
        assert_eq!(
            toml_misplaced_desc("07:32:00"),
            ("LocalTime".to_string(), false)
        );
        assert_eq!(toml_misplaced_desc("{a = 1}"), ("{".to_string(), false));
        assert_eq!(toml_misplaced_desc(","), (",".to_string(), false));
        assert_eq!(
            toml_misplaced_desc("bob"),
            (
                "parsing error: no value can start with b".to_string(),
                false
            )
        );
        // `[` 之后官方按「表键」继续解析，列号落在 `[` 之后一格。
        assert_eq!(
            toml_misplaced_desc("[1]"),
            ("\"1\", was expecting a table key".to_string(), true)
        );
        assert_eq!(
            toml_misplaced_desc("[]"),
            ("\"]\", was expecting a table key".to_string(), true)
        );
        assert_eq!(
            toml_misplaced_desc("[a]"),
            (
                "no value can start with a, was expecting a table key".to_string(),
                true
            )
        );
    }

    /// `toml_value_span` 只量第一个值。
    #[test]
    fn value_span_covers_one_value() {
        assert_eq!(toml_value_span("1 2"), 1);
        assert_eq!(toml_value_span("\"x\" 2"), 3);
        assert_eq!(toml_value_span("[1, 2] 3"), 6);
        assert_eq!(toml_value_span("{a = 1} 3"), 7);
        assert_eq!(toml_value_span("1979-05-27 07:32:00"), 10);
    }

    /// `inf`/`nan` 在 `json.Marshal` 阶段被拒（官方 `failed to convert map to json`）。
    #[test]
    fn non_finite_floats_fail_json_conversion() {
        assert_eq!(toml_non_finite_tag("log = inf\n"), Some("+Inf"));
        assert_eq!(toml_non_finite_tag("log = -inf\n"), Some("-Inf"));
        assert_eq!(toml_non_finite_tag("log = nan\n"), Some("NaN"));
        assert_eq!(toml_non_finite_tag("log = [1, inf]\n"), Some("+Inf"));
        assert_eq!(toml_non_finite_tag("log = 1.5\n"), None);
        match convert_text_to_json("log = inf\n", "toml") {
            Err(e) => {
                let msg = match e {
                    ConfigReadError::Open(m) | ConfigReadError::Decode(m) => m,
                };
                assert!(
                    msg.contains("failed to convert map to json > json: unsupported value: +Inf"),
                    "{msg}"
                );
            }
            Ok(v) => panic!("unexpected ok: {v}"),
        }
    }

    /// 裸反斜杠：go-toml 在键扫描期就报错，表头内是 `invalid bare key character`。
    #[test]
    fn bare_backslash_errors_match_go_toml_v1() {
        let cases: &[(&str, &str)] = &[
            (
                "[routing]\\ndomainStrategy = \"AsIs\"\\n",
                "(1, 10): parsing error: keys cannot contain \\ character",
            ),
            (
                "[a\\]\n",
                "(1, 2): invalid table array key: invalid bare key character: \\",
            ),
            (
                "[ab\\]\n",
                "(1, 2): invalid table array key: invalid bare key character: \\",
            ),
            (
                " [a\\]\n",
                "(1, 3): invalid table array key: invalid bare key character: \\",
            ),
            (
                "[[a\\]]\n",
                "(1, 3): invalid table array key: invalid bare key character: \\",
            ),
            (
                "[a.b\\]\n",
                "(1, 2): invalid table array key: invalid bare key character: \\",
            ),
            (
                "a\\ = 1\n",
                "(1, 1): parsing error: keys cannot contain \\ character",
            ),
            (
                "\\\n",
                "(1, 1): parsing error: keys cannot contain \\ character",
            ),
            (
                "a = 1\nb\\ = 2\n",
                "(2, 1): parsing error: keys cannot contain \\ character",
            ),
            (
                "[a]\n  x\\ = 1\n",
                "(2, 3): parsing error: keys cannot contain \\ character",
            ),
            (
                "[a] x\\ = 1\n",
                "(1, 5): parsing error: keys cannot contain \\ character",
            ),
            (
                "a = 1\n[log]\nloglevel = \"warning\"\n\\\n",
                "(4, 1): parsing error: keys cannot contain \\ character",
            ),
            (
                "a = \"v\" \\\n",
                "(1, 9): parsing error: no value can start with \\",
            ),
        ];
        for (text, want) in cases {
            match toml_to_json(text) {
                Err(msg) => assert_eq!(msg, *want, "input {text:?}"),
                Ok(v) => panic!("unexpected ok for {text:?}: {v}"),
            }
        }
    }

    /// go-toml v1 接受表头同行跟键值，本仓拆行后重试。
    #[test]
    fn header_line_with_inline_key_matches_go_toml_v1() {
        for text in [
            "[log] loglevel = \"warning\"\n",
            "[log]loglevel = \"warning\"\n",
            "[a][b]\n",
            "[a] b = 1\nc = 2\n",
            "[a.b] x = 1\n",
            "[[inbounds]] port = 1080\n",
        ] {
            assert!(toml_to_json(text).is_ok(), "应解析成功: {text:?}");
        }
        assert_eq!(
            toml_to_json("[a] b = 1\n").unwrap()["a"]["b"],
            Value::from(1)
        );
        // 多行字符串里的表头样式内容不能被拆开。
        assert!(toml_to_json("a = \"\"\"\n[x] y\n\"\"\"\n").is_ok());
        assert_eq!(
            toml_to_json("a = \"\"\"\n[x] y\n\"\"\"\n").unwrap()["a"],
            Value::String("[x] y\n".into())
        );
        // 单行字符串同理。
        assert_eq!(
            toml_to_json("a = \"[x] y\"\n").unwrap()["a"],
            Value::String("[x] y".into())
        );
    }

    /// 表头专项诊断与 dotted key 后同名空表头。
    #[test]
    fn table_header_diagnostics() {
        assert_eq!(
            toml_to_json("[log] x\n").unwrap_err(),
            "(1, 7): parsing error: keys cannot contain new lines"
        );
        assert_eq!(
            toml_to_json("[]\n").unwrap_err(),
            "(1, 2): unexpected token \"]\", was expecting a table key"
        );
        assert_eq!(
            toml_to_json("[log.]\n").unwrap_err(),
            "(1, 2): invalid table array key: unexpected end of key"
        );
        assert_eq!(
            toml_to_json("log = {a = 1}\n[log.b]\n").unwrap_err(),
            "(2, 2): could not re-define exist inline table or its sub-table : log.b"
        );
        // dotted key 隐式建表后，再显式声明同名空表头是合法的。
        let v = toml_to_json("log.level = 1\n[log]\n").unwrap();
        assert_eq!(v["log"]["level"], Value::from(1));
    }

    /// 值后多余 token 的完整诊断（列号 1-based，String/`[` 再 +1）。
    #[test]
    fn misplaced_token_diagnostics() {
        assert_eq!(
            toml_to_json("log = 1 2\n").unwrap_err(),
            "(1, 9): unexpected token Integer"
        );
        assert_eq!(
            toml_to_json("log = 1 \"x\"\n").unwrap_err(),
            "(1, 10): unexpected token String"
        );
        assert_eq!(
            toml_to_json("log = true false\n").unwrap_err(),
            "(1, 12): unexpected token False"
        );
        assert_eq!(
            toml_to_json("log = 1 bob = 2\n").unwrap_err(),
            "(1, 9): parsing error: no value can start with b"
        );
        assert_eq!(
            toml_to_json("log = 1 [1]\n").unwrap_err(),
            "(1, 10): unexpected token \"1\", was expecting a table key"
        );
    }
}

#[cfg(test)]
mod configfmt_toml_date_gap_tests {
    use super::*;

    fn err(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(_) => "<ok>".to_string(),
            Err(ConfigReadError::Decode(e)) => e,
            Err(_) => "<other>".to_string(),
        }
    }

    /// go-toml v1 不认裸 local date，错误串与列号按官方实测对齐。
    #[test]
    fn bare_local_date_matches_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("d = 1979-05-27\n"),
            format!("{head}(1, 15): parsing error: incorrect date/time separation character: ")
        );
        assert_eq!(
            err("   d = 1979-05-27\n"),
            format!("{head}(1, 18): parsing error: incorrect date/time separation character: ")
        );
        assert_eq!(
            err("d = 1979-05-27X\n"),
            format!("{head}(1, 15): parsing error: incorrect date/time separation character: X")
        );
        assert_eq!(
            err("arr = [1979-05-27]\n"),
            format!("{head}(1, 18): missing comma")
        );
        // 尾随空格 / 行尾注释 / 空格接时间，官方都接受。
        assert_eq!(err("d = 1979-05-27 \n"), "<ok>");
        assert_eq!(err("d = 1979-05-27 # c\n"), "<ok>");
        assert_eq!(err("d = 1979-05-27 07:32:00Z\n"), "<ok>");
    }

    /// date 后紧跟时间时的结构校验。
    #[test]
    fn local_datetime_structure_matches_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("d = 1979-05-27T\n"),
            format!("{head}(1, 16): parsing error: invalid hour digit in time: ")
        );
        assert_eq!(
            err("d = 1979-05-27T07:32\n"),
            format!("{head}(1, 16): parsing error: time minute/second separator should be :, not ")
        );
        assert_eq!(
            err("d = 1979-05-27T07:32:00.\n"),
            format!("{head}(1, 16): parsing error: expected at least one digit in time's fraction, not ")
        );
        assert_eq!(
            err("d = 1979-05-27T07:32:00+0800\n"),
            format!("{head}(1, 24): parsing error: time offset hour/minute separator should be :, not 0")
        );
        assert_eq!(
            err("d = 1979-05-27T07:32:00x\n"),
            format!("{head}(1, 24): parsing error: no value can start with x")
        );
        assert_eq!(
            err("a = [1979-05-27T]\n"),
            format!("{head}(1, 17): missing comma")
        );
        assert_eq!(err("d = 1979-05-27T07:32:00.5Z\n"), "<ok>");
        assert_eq!(err("d = 1979-05-27T07:32:00+08:00\n"), "<ok>");
    }

    /// 非 4 位年份、单数字月份、带时区的越界值：文案与列号按官方实测。
    #[test]
    fn date_shape_and_zone_range_errors_match_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("d = 197-05-27\n"),
            format!("{head}(1, 8): unexpected token Integer")
        );
        assert_eq!(
            err("d = 19790-05-27\n"),
            format!("{head}(1, 10): unexpected token Integer")
        );
        assert_eq!(
            err("d = 1979-5-27\n"),
            format!("{head}(1, 5): invalid month digit in date: -")
        );
        assert_eq!(
            err("d = 1979-05-27T25:00:00Z\n"),
            format!("{head}(1, 5): parsing time \"1979-05-27T25:00:00Z\": hour out of range")
        );
        assert_eq!(
            err("d = 1979-05-27T10:61:00Z\n"),
            format!("{head}(1, 5): parsing time \"1979-05-27T10:61:00Z\": minute out of range")
        );
        assert_eq!(
            err("d = 1979-05-27T10:00:61Z\n"),
            format!("{head}(1, 5): parsing time \"1979-05-27T10:00:61Z\": second out of range")
        );
        // 空格分隔的越界值：官方回显统一用 `T`。
        assert_eq!(
            err("d = 1979-05-27 25:00:00Z\n"),
            format!("{head}(1, 5): parsing time \"1979-05-27T25:00:00Z\": hour out of range")
        );
        // 缺时区时仍走布局不匹配的 cannot parse。
        assert_eq!(
            err("d = 1979-05-27T25:00:00\n"),
            format!("{head}(1, 5): parsing time \"1979-05-27T25:00:00\" as \"2006-01-02t15:04:05.999999999\": cannot parse \"T25:00:00\" as \"t\"")
        );
    }

    /// 月/日/时越界与位数不足的文案。
    #[test]
    fn local_date_range_errors_match_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("d = 1979-13-01\n"),
            format!("{head}(1, 5): parsing time \"1979-13-01\": month out of range")
        );
        assert_eq!(
            err("d = 1979-05-32\n"),
            format!("{head}(1, 5): parsing time \"1979-05-32\": day out of range")
        );
        assert_eq!(
            err("d = 1979-05-27T25:00:00\n"),
            format!("{head}(1, 5): parsing time \"1979-05-27T25:00:00\" as \"2006-01-02t15:04:05.999999999\": cannot parse \"T25:00:00\" as \"t\"")
        );
        // 位数不足的 date 前缀没有 `parsing error:` 前缀。
        assert_eq!(
            err("d = 1979-05-2\n"),
            format!("{head}(1, 5): invalid day digit in date: ")
        );
        assert_eq!(
            err("d = 1979-0\n"),
            format!("{head}(1, 5): invalid month digit in date: ")
        );
    }

    /// 字符串与注释里的 date 形状不能被误判。
    #[test]
    fn date_shape_in_string_and_comment_is_ignored() {
        assert_eq!(err("s = \"1979-05-27\"\n"), "<ok>");
        assert_eq!(err("# 1979-05-27\n"), "<ok>");
        assert_eq!(err("s = '''1979-05-27'''\n"), "<ok>");
    }
}

#[cfg(test)]
mod configfmt_toml_local_time_gap_tests {
    use super::*;

    fn err(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(_) => "<ok>".to_string(),
            Err(ConfigReadError::Decode(e)) => e,
            Err(_) => "<other>".to_string(),
        }
    }

    /// local time 的结构错：列号落在值起始，且不带 `parsing error:` 前缀。
    #[test]
    fn local_time_structure_matches_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("t = 07:\n"),
            format!("{head}(1, 5): invalid minute digit in time: ")
        );
        assert_eq!(
            err("t = 07:3\n"),
            format!("{head}(1, 5): invalid minute digit in time: ")
        );
        assert_eq!(
            err("t = 07:32\n"),
            format!("{head}(1, 5): time minute/second separator should be :, not ")
        );
        assert_eq!(
            err("t = 07:32:\n"),
            format!("{head}(1, 5): invalid second digit in time: ")
        );
        assert_eq!(
            err("t = 07:32:0\n"),
            format!("{head}(1, 5): invalid second digit in time: ")
        );
        assert_eq!(
            err("t = 07:32:00.\n"),
            format!("{head}(1, 5): expected at least one digit in time's fraction, not ")
        );
        // 数组内结构错不是 missing comma，`]` 原样出现在文案里。
        assert_eq!(
            err("a = [07:32]\n"),
            format!("{head}(1, 6): time minute/second separator should be :, not ]")
        );
    }

    /// 结构完整后才做范围检查；时间 token 之后的残段按「值后多余 token」处理。
    #[test]
    fn local_time_range_and_tail_match_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("t = 60:00:00\n"),
            format!("{head}(1, 5): parsing time \"60:00:00\": hour out of range")
        );
        assert_eq!(
            err("t = 07:60:00\n"),
            format!("{head}(1, 5): parsing time \"07:60:00\": minute out of range")
        );
        assert_eq!(
            err("t = 07:32:60\n"),
            format!("{head}(1, 5): parsing time \"07:32:60\": second out of range")
        );
        assert_eq!(
            err("t = 07:32:00Z\n"),
            format!("{head}(1, 13): parsing error: no value can start with Z")
        );
        assert_eq!(
            err("t = 07:32:00x\n"),
            format!("{head}(1, 13): parsing error: no value can start with x")
        );
        assert_eq!(
            err("t = 07:32:00 z\n"),
            format!("{head}(1, 14): parsing error: no value can start with z")
        );
        assert_eq!(
            err("t = 07:32:00.5Z\n"),
            format!("{head}(1, 15): parsing error: no value can start with Z")
        );
        assert_eq!(
            err("t = 07:32:00+08:00\n"),
            format!("{head}(1, 13): unexpected token Integer")
        );
        assert_eq!(
            err("a = [07:32:00Z]\n"),
            format!("{head}(1, 14): missing comma")
        );
        // 单位数小时：前导整数先成为值，冒号处报无法开始新值。
        assert_eq!(
            err("t = 7:32:00\n"),
            format!("{head}(1, 6): parsing error: no value can start with :")
        );
        assert_eq!(err("t = 07:32:00\n"), "<ok>");
        assert_eq!(err("t = 07:32:00.5\n"), "<ok>");
    }
}

#[cfg(test)]
mod configfmt_toml_number_gap_tests {
    use super::*;

    fn out(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(s) => s,
            Err(_) => "<err>".to_string(),
        }
    }

    fn err(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(_) => "<ok>".to_string(),
            Err(ConfigReadError::Decode(e)) => e,
            Err(_) => "<other>".to_string(),
        }
    }

    /// go-toml v1 宽松接受两位前导零，且长度 ≥3 的零前缀整数报 invalid base。
    #[test]
    fn leading_zero_numbers_match_go_toml_v1() {
        assert_eq!(out("a = 08\n"), r#"{"a":8}"#);
        assert_eq!(out("a = 00\n"), r#"{"a":0}"#);
        assert_eq!(out("a = 0_1\n"), r#"{"a":1}"#);
        assert_eq!(out("a = +07\n"), r#"{"a":7}"#);
        assert_eq!(out("a = -07\n"), r#"{"a":-7}"#);
        assert_eq!(out("a = 07.5\n"), r#"{"a":7.5}"#);
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(err("a = 077\n"), format!("{head}invalid base"));
        assert_eq!(err("a = 000\n"), format!("{head}invalid base"));
        assert_eq!(err("a = 07_7\n"), format!("{head}invalid base"));
    }

    /// 进制前缀与下划线的词法文案。
    #[test]
    fn number_lex_errors_match_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("a = 0x\n"),
            format!("{head}(1, 5): number needs at least one digit")
        );
        assert_eq!(
            err("a = 0xZZ\n"),
            format!("{head}(1, 5): number needs at least one digit")
        );
        assert_eq!(
            err("a = 0X1f\n"),
            format!("{head}(1, 5): unknown number base: X. possible options are x (hex) o (octal) b (binary)")
        );
        assert_eq!(
            err("a = 1__0\n"),
            format!("{head}(1, 5): invalid use of _ in number")
        );
        assert_eq!(
            err("a = 1_\n"),
            format!("{head}(1, 5): invalid use of _ in number")
        );
        assert_eq!(
            err("a = +_1\n"),
            format!("{head}(1, 5): invalid use of _ in number")
        );
        assert_eq!(
            err("a = _1\n"),
            format!("{head}(1, 5): no value can start with _")
        );
        // 十六进制前缀后的下划线单独用 hex 措辞，八进制/二进制仍用 number。
        assert_eq!(
            err("a = 0x_1\n"),
            format!("{head}(1, 5): invalid use of _ in hex number")
        );
        assert_eq!(
            err("a = 0o_1\n"),
            format!("{head}(1, 5): invalid use of _ in number")
        );
        // 进制数字结束后的残段按「值后多余 token」处理。
        assert_eq!(
            err("a = 0x1Z\n"),
            format!("{head}(1, 8): parsing error: no value can start with Z")
        );
        assert_eq!(
            err("a = 0o78\n"),
            format!("{head}(1, 8): unexpected token Integer")
        );
        assert_eq!(out("a = 1_0_0\n"), r#"{"a":100}"#);
        assert_eq!(out("a = 0x1_f\n"), r#"{"a":31}"#);
    }
}

#[cfg(test)]
mod configfmt_toml_float_gap_tests {
    use super::*;

    fn err(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(_) => "<ok>".to_string(),
            Err(ConfigReadError::Decode(e)) => e,
            Err(_) => "<other>".to_string(),
        }
    }

    /// go-toml v1 的浮点词法：点不能开头/结尾，空指数交 strconv，大写 Inf/NaN 不算值。
    #[test]
    fn float_lex_errors_match_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("a = 1.\n"),
            format!("{head}(1, 5): float cannot end with a dot")
        );
        assert_eq!(
            err("a = .5\n"),
            format!("{head}(1, 5): cannot start float with a dot")
        );
        assert_eq!(
            err("a = 1e\n"),
            format!("{head}(1, 5): strconv.ParseFloat: parsing \"1e\": invalid syntax")
        );
        assert_eq!(
            err("a = 1e+\n"),
            format!("{head}(1, 5): strconv.ParseFloat: parsing \"1e+\": invalid syntax")
        );
        assert_eq!(
            err("a = 1.5e\n"),
            format!("{head}(1, 5): strconv.ParseFloat: parsing \"1.5e\": invalid syntax")
        );
        assert_eq!(
            err("a = Inf\n"),
            format!("{head}(1, 5): no value can start with I")
        );
        assert_eq!(
            err("a = NaN\n"),
            format!("{head}(1, 5): no value can start with N")
        );
    }
}

#[cfg(test)]
mod configfmt_toml_structure_gap_tests {
    use super::*;

    fn out(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(s) => s,
            Err(_) => "<err>".to_string(),
        }
    }

    fn err(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(_) => "<ok>".to_string(),
            Err(ConfigReadError::Decode(e)) => e,
            Err(_) => "<other>".to_string(),
        }
    }

    /// 表头键：空键、连续点、前导点、普通表后重复声明为表数组。
    #[test]
    fn table_header_keys_match_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("[ ]\n"),
            format!("{head}(1, 2): invalid table array key: empty key")
        );
        assert_eq!(
            err("[a..b]\n"),
            format!("{head}(1, 2): invalid table array key: expecting key part after dot")
        );
        assert_eq!(
            err("[..a]\n"),
            format!("{head}(1, 2): invalid table array key: expecting key part after dot")
        );
        assert_eq!(
            err("[a]\n[[a]]\n"),
            format!("{head}(2, 3): key \"a\" is already assigned and not of type table array")
        );
        // 前导单个点被官方跳过，等价 `[a]`。
        assert_eq!(out("[.a]\nb = 1\n"), r#"{"a":{"b":1}}"#);
        assert_eq!(out("[.a.b]\nc = 1\n"), r#"{"a":{"b":{"c":1}}}"#);
        // 子表不受影响。
        assert_eq!(out("[a]\n[[a.b]]\nc = 1\n"), r#"{"a":{"b":[{"c":1}]}}"#);
    }

    /// 数组空元素与内联表逗号结构。
    #[test]
    fn comma_structures_match_go_toml_v1() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(err("a = [,]\n"), format!("{head}unhandled token: \",\""));
        assert_eq!(err("a = [ , 1]\n"), format!("{head}unhandled token: \",\""));
        assert_eq!(
            err("a = [1, ,2]\n"),
            format!("{head}unhandled token: \",\"")
        );
        assert_eq!(
            err("a = {b=1,}\n"),
            format!("{head}(1, 9): trailing comma at the end of inline table")
        );
        assert_eq!(
            err("a = {b=1 ,}\n"),
            format!("{head}(1, 10): trailing comma at the end of inline table")
        );
        assert_eq!(
            err("a = { , }\n"),
            format!(
                "{head}(1, 7): unexpected token type in inline table: keys cannot contain , character"
            )
        );
        // 合法的尾随逗号数组照旧接受。
        assert_eq!(out("a = [1,]\n"), r#"{"a":[1]}"#);
        assert_eq!(out("a = {b=1, c=2}\n"), r#"{"a":{"b":1,"c":2}}"#);
    }
}

#[cfg(test)]
mod configfmt_toml_escape_gap_tests {
    use super::*;

    fn err(t: &str) -> String {
        match convert_text_to_json(t, "toml") {
            Ok(_) => "<ok>".to_string(),
            Err(ConfigReadError::Decode(e)) => e,
            Err(_) => "<other>".to_string(),
        }
    }

    /// 官方把转义错误一律定位到字符串内容起始（开引号后一位）。
    #[test]
    fn escape_errors_anchor_at_string_content() {
        let head = "infra/conf/serial: failed to convert toml to map > ";
        assert_eq!(
            err("a = \"x\\q\"\n"),
            format!("{head}(1, 6): invalid escape sequence: \\q")
        );
        assert_eq!(
            err("   a = \"\\q\"\n"),
            format!("{head}(1, 9): invalid escape sequence: \\q")
        );
        assert_eq!(
            err("a = [ \"\\q\" ]\n"),
            format!("{head}(1, 8): invalid escape sequence: \\q")
        );
        assert_eq!(
            err("a = \"\\x4\"\n"),
            format!("{head}(1, 6): invalid escape sequence: \\x")
        );
        assert_eq!(
            err("a = \"\\u123\"\n"),
            format!("{head}(1, 6): unfinished unicode escape")
        );
        // 行尾裸反斜杠是 unclosed，普通未闭合按裸换行字符报。
        assert_eq!(err("a = \"x\\\n"), format!("{head}(1, 6): unclosed string"));
        assert_eq!(
            err("a = \"x\n"),
            format!("{head}(1, 6): unescaped control character U+000A")
        );
    }
}

#[cfg(test)]
mod yaml_complex_key_tests {
    use super::*;

    fn bad_key(text: &str) -> Option<String> {
        let lines = yaml_lines(text).expect("lines");
        yaml_complex_key_error(&lines)
    }

    #[test]
    fn flow_seq_key_literal() {
        assert_eq!(
            bad_key("? [a, b]\n: 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{\"a\", \"b\"}")
        );
    }

    #[test]
    fn flow_map_key_literal() {
        assert_eq!(
            bad_key("? {a: 1}\n: 1\n").as_deref(),
            Some("yaml: invalid map key: map[interface {}]interface {}{\"a\":1}")
        );
    }

    #[test]
    fn empty_seq_and_nil_element() {
        assert_eq!(
            bad_key("? []\n: 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{}")
        );
        assert_eq!(
            bad_key("? [~]\n: 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{interface {}(nil)}")
        );
    }

    #[test]
    fn nested_bad_key_reported_innermost() {
        // 外层 key 本身是 map，但内层的 `[x]` 先被解出来。
        assert_eq!(
            bad_key("? {m: {[x]: 1}}\n: 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{\"x\"}")
        );
        assert_eq!(
            bad_key("{{a: 1}: 2}").as_deref(),
            Some("yaml: invalid map key: map[interface {}]interface {}{\"a\":1}")
        );
    }

    #[test]
    fn nested_block_and_seq_item() {
        assert_eq!(
            bad_key("a:\n  ? [x]\n  : 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{\"x\"}")
        );
        assert_eq!(
            bad_key("- ? [a]\n  : 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{\"a\"}")
        );
        assert_eq!(
            bad_key("x: {[a]: 1}\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{\"a\"}")
        );
    }

    #[test]
    fn map_key_order_matches_go_fmt() {
        assert_eq!(
            bad_key("? {\"z\": 1, \"A\": 2, \"a\": 3}\n: 1\n").as_deref(),
            Some("yaml: invalid map key: map[interface {}]interface {}{\"A\":2, \"a\":3, \"z\":1}")
        );
        assert_eq!(
            bad_key("? {1: a, \"b\": c}\n: 1\n").as_deref(),
            Some("yaml: invalid map key: map[interface {}]interface {}{\"b\":\"c\", 1:\"a\"}")
        );
    }

    #[test]
    fn alias_key_resolves_through_anchor() {
        assert_eq!(
            bad_key("x: &k [a]\n? *k\n: 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{\"a\"}")
        );
        assert_eq!(
            bad_key("x: &k\n  - a\n? *k\n: 1\n").as_deref(),
            Some("yaml: invalid map key: []interface {}{\"a\"}")
        );
        // 标量别名作键合法。
        assert_eq!(bad_key("x: &k a\n? *k\n: 1\n"), None);
    }

    #[test]
    fn tag_only_value_takes_following_block() {
        // 值位置只有 tag 时，go-yaml 对 collection 节点忽略标量 tag。
        let v = yaml_to_json("base: !!map\n  a: 1\n").unwrap();
        assert_eq!(v["base"]["a"], Value::from(1));
        let v = yaml_to_json("base: !!seq\n  - a\n").unwrap();
        assert_eq!(v["base"][0], Value::String("a".into()));
        let v = yaml_to_json("base: &b !!map\n  a: 1\n").unwrap();
        assert_eq!(v["base"]["a"], Value::from(1));
        // tag 与块形态不匹配时也按块自身类型解。
        let v = yaml_to_json("base: !!seq\n  a: 1\n").unwrap();
        assert_eq!(v["base"]["a"], Value::from(1));
        // 顶层只有 tag。
        let v = yaml_to_json("!!map\n  a: 1\n").unwrap();
        assert_eq!(v["a"], Value::from(1));
        // tag 后既无内联值也无块：值为 null。
        let v = yaml_to_json("base: !!map\n").unwrap();
        assert_eq!(v["base"], Value::Null);
    }

    #[test]
    fn scalar_and_quoted_keys_are_legal() {
        assert_eq!(bad_key("? \"a\"\n: 1\n"), None);
        assert_eq!(bad_key("x: {\"[a]\": 1}\n"), None);
        assert_eq!(bad_key("? 1.0\n: 1\n"), None);
        assert_eq!(bad_key("log:\n  loglevel: warning\n"), None);
    }
}

#[cfg(test)]
mod lone_surrogate_repair_tests {
    use super::repair_lone_surrogates;

    #[test]
    fn repairs_lone_surrogates_like_go() {
        let fix = |t: &str| repair_lone_surrogates(t).into_owned();
        // 孤高位/孤低位：替换成 `\ufffd`（等长，位置不变）。
        assert_eq!(fix(r#"{"a":"\ud800"}"#), r#"{"a":"\ufffd"}"#);
        assert_eq!(fix(r#"{"a":"\udc00"}"#), r#"{"a":"\ufffd"}"#);
        assert_eq!(fix(r#"{"a":"\ud800\u0041"}"#), r#"{"a":"\ufffd\u0041"}"#);
        assert_eq!(fix(r#"{"a":"\ud800\ud800"}"#), r#"{"a":"\ufffd\ufffd"}"#);
        // 成对代理原样保留；字符串外的 `\u` 不动（那不是 JSON 字符串）。
        assert_eq!(fix(r#"{"a":"\ud83d\ude00"}"#), r#"{"a":"\ud83d\ude00"}"#);
        assert_eq!(fix(r#"\ud800"#), r#"\ud800"#);
        // 不需要修复时零拷贝。
        assert!(matches!(
            repair_lone_surrogates(r#"{"a":1}"#),
            std::borrow::Cow::Borrowed(_)
        ));
    }
}
