//! 带字节偏移的最小 JSON 扫描器，只用于复刻官方（Go `encoding/json`）在
//! 「类型不匹配」时的报错位置：`failed to read config file at line L char C`。
//!
//! 官方把 `json.UnmarshalTypeError.Offset` 交给 `findOffset` 换算成行列，其中
//! `char` 是 **行内字节数**（从行首数到出错值末尾），`line` 从 1 开始。这里保持
//! 同样的口径：节点记录值的「最后一个字节之后」的偏移（`end`），行列由 `end` 换算。

pub struct Node {
    pub kind: Kind,
    /// 值的第一个字节偏移（0 基）。
    pub start: usize,
    /// 值最后一个字节之后的字节偏移（0 基）。
    pub end: usize,
}

pub struct Field {
    pub key: String,
    /// 键的字符串 token 结束偏移（含结尾引号之后），官方 map key 报错用这个位置。
    pub key_end: usize,
    pub value: Node,
}

pub enum Kind {
    Object(Vec<Field>),
    Array(Vec<Node>),
    /// `null` / `true` / `false` / 数字 / 字符串，附 Go 的类型名。
    Leaf(&'static str),
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn string_end(&mut self) -> Option<usize> {
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        while self.i < self.b.len() {
            match self.b[self.i] {
                b'\\' => self.i += 2,
                b'"' => {
                    self.i += 1;
                    return Some(self.i);
                }
                _ => self.i += 1,
            }
        }
        None
    }

    fn value(&mut self) -> Option<Node> {
        self.ws();
        let c = *self.b.get(self.i)?;
        match c {
            b'{' => {
                let start = self.i;
                self.i += 1;
                let mut fields = Vec::new();
                loop {
                    self.ws();
                    if self.b.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        break;
                    }
                    let start = self.i;
                    self.string_end()?;
                    let key_end = self.i;
                    let key = String::from_utf8_lossy(&self.b[start + 1..self.i - 1]).into_owned();
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let value = self.value()?;
                    fields.push(Field { key, key_end, value });
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
                Some(Node { kind: Kind::Object(fields), start, end: self.i })
            }
            b'[' => {
                let start = self.i;
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.ws();
                    if self.b.get(self.i) == Some(&b']') {
                        self.i += 1;
                        break;
                    }
                    items.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
                Some(Node { kind: Kind::Array(items), start, end: self.i })
            }
            b'"' => {
                let start = self.i;
                let end = self.string_end()?;
                Some(Node { kind: Kind::Leaf("string"), start, end })
            }
            b't' | b'f' => {
                let start = self.i;
                let word = if c == b't' { b"true".as_slice() } else { b"false".as_slice() };
                if self.b[self.i..].starts_with(word) {
                    self.i += word.len();
                    Some(Node { kind: Kind::Leaf("bool"), start, end: self.i })
                } else {
                    None
                }
            }
            b'n' => {
                let start = self.i;
                if self.b[self.i..].starts_with(b"null") {
                    self.i += 4;
                    Some(Node { kind: Kind::Leaf("null"), start, end: self.i })
                } else {
                    None
                }
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    self.i += 1;
                }
                if self.i == start {
                    return None;
                }
                Some(Node { kind: Kind::Leaf("number"), start, end: self.i })
            }
        }
    }
}

pub fn parse(raw: &str) -> Option<Node> {
    let mut p = Parser { b: raw.as_bytes(), i: 0 };
    p.ws();
    p.value()
}

/// 官方 `findOffset`：返回 `(line, char)`，`char` 为行内字节数。
/// 偏移越界（`>= 文本长度`）时官方不出位置，返回 `None`。
pub fn line_char(raw: &str, end: usize) -> Option<(usize, usize)> {
    let b = raw.as_bytes();
    if end >= b.len() {
        return None;
    }
    let mut line = 1;
    let mut char = 0;
    for (i, x) in b.iter().enumerate() {
        if i == end {
            break;
        }
        if *x == b'\n' {
            line += 1;
            char = 0;
        } else {
            char += 1;
        }
    }
    Some((line, char))
}

/// 官方 `json.UnmarshalTypeError.Offset`：标量是值末尾，复合值（`[`/`{`）是开括号之后
/// 一个字节（Go 在读到分隔符时就报类型不符，不再往里读）。
fn err_offset(n: &Node) -> usize {
    match n.kind {
        Kind::Leaf(_) => n.end,
        Kind::Array(_) | Kind::Object(_) => n.start + 1,
    }
}

fn kind_name(k: &Kind) -> &'static str {
    match k {
        Kind::Object(_) => "object",
        Kind::Array(_) => "array",
        Kind::Leaf(n) => n,
    }
}

fn field<'n>(node: &'n Node, key: &str) -> Option<&'n Node> {
    let Kind::Object(fields) = &node.kind else {
        return None;
    };
    fields.iter().find(|f| f.key == key).map(|f| &f.value)
}

fn is_null(n: &Node) -> bool {
    matches!(n.kind, Kind::Leaf("null"))
}

fn type_err(node: &Node, path: &str, go_type: &str, struct_prefix: bool) -> (usize, String) {
    (
        err_offset(node),
        format!(
            "json: cannot unmarshal {} into {}{} of type {}",
            kind_name(&node.kind),
            if struct_prefix { "Go struct field " } else { "" },
            path,
            go_type
        ),
    )
}

/// `Config` 顶层与常见子字段的解码期类型错误（官方 `serial.DecodeJSONConfig` 的
/// `json.UnmarshalTypeError`）。前缀口径与实测一致：
/// - 顶层/嵌套 struct 字段：`Go struct field Config.<path>`；
/// - 数组元素：`Config.inbounds.0`（**没有** `Go struct field `）；
/// - `null` 一律放行（Go 零值 / nil slice）。
pub fn schema_decode_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    if !matches!(root.kind, Kind::Object(_)) {
        return None;
    }
    let mut errs: Vec<(usize, String)> = Vec::new();

    if let Some(n) = field(&root, "log").filter(|n| !is_null(n)) {
        if !matches!(n.kind, Kind::Object(_)) {
            errs.push(type_err(n, "Config.log", "conf.LogConfig", true));
        } else if let Some(v) = field(n, "loglevel").filter(|v| !is_null(v)) {
            if !matches!(v.kind, Kind::Leaf("string")) {
                errs.push(type_err(v, "Config.log.loglevel", "string", true));
            }
        }
    }

    for (key, go_elem) in [
        ("inbounds", "conf.InboundDetourConfig"),
        ("outbounds", "conf.OutboundDetourConfig"),
    ] {
        let Some(n) = field(&root, key).filter(|n| !is_null(n)) else {
            continue;
        };
        let slice_type = if key == "inbounds" {
            "[]conf.InboundDetourConfig"
        } else {
            "[]conf.OutboundDetourConfig"
        };
        let Kind::Array(items) = &n.kind else {
            errs.push(type_err(n, &format!("Config.{key}"), slice_type, true));
            continue;
        };
        for (i, item) in items.iter().enumerate() {
            if is_null(item) {
                continue;
            }
            if !matches!(item.kind, Kind::Object(_)) {
                errs.push(type_err(
                    item,
                    &format!("Config.{key}.{i}"),
                    go_elem,
                    false,
                ));
                continue;
            }
            if let Some(p) = field(item, "protocol").filter(|p| !is_null(p)) {
                if !matches!(p.kind, Kind::Leaf("string")) {
                    errs.push(type_err(
                        p,
                        &format!("Config.{key}.{i}.protocol"),
                        "string",
                        true,
                    ));
                }
            }
        }
    }

    if let Some(n) = field(&root, "routing").filter(|n| !is_null(n)) {
        if !matches!(n.kind, Kind::Object(_)) {
            errs.push(type_err(n, "Config.routing", "conf.RouterConfig", true));
        } else if let Some(v) = field(n, "rules").filter(|v| !is_null(v)) {
            if !matches!(v.kind, Kind::Array(_)) {
                errs.push(type_err(v, "Config.routing.rules", "[]jsontext.Value", true));
            }
        }
    }

    if let Some(n) = field(&root, "dns").filter(|n| !is_null(n)) {
        if !matches!(n.kind, Kind::Object(_)) {
            errs.push(type_err(n, "Config.dns", "conf.DNSConfig", true));
        } else if let Some(v) = field(n, "servers").filter(|v| !is_null(v)) {
            if !matches!(v.kind, Kind::Array(_)) {
                errs.push(type_err(
                    v,
                    "Config.dns.servers",
                    "[]*conf.NameServerConfig",
                    true,
                ));
            }
        }
    }

    errs.into_iter().min_by_key(|(pos, _)| *pos)
}

/// `routing.rules[]` 的 Build 期字段错误（官方 rules 是 `[]jsontext.Value`，元素在
/// `infra/conf/routing.go` 里逐条解析）。顺序按官方：先 tag 字段，再 string list 字段。
/// 这些错误**没有** `at line L char C`。
pub fn rules_build_error(raw: &str) -> Option<String> {
    let root = parse(raw)?;
    let Some(routing) = field(&root, "routing") else {
        return None;
    };
    if !matches!(routing.kind, Kind::Object(_)) {
        return None;
    }
    let Some(rules) = field(routing, "rules") else {
        return None;
    };
    let Kind::Array(items) = &rules.kind else {
        return None;
    };
    for item in items {
        let Kind::Object(fields) = &item.kind else {
            continue;
        };
        for f in fields {
            if (f.key == "outboundTag" || f.key == "balancerTag")
                && !is_null(&f.value)
                && !matches!(f.value.kind, Kind::Leaf("string"))
            {
                return Some(format!(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid router rule > json: cannot unmarshal {} into Go struct field \
RouterRule.{} of type string",
                    kind_name(&f.value.kind),
                    f.key
                ));
            }
        }
        for f in fields {
            if matches!(f.key.as_str(), "domain" | "ip" | "network" | "inboundTag")
                && !is_null(&f.value)
            {
                let ok = match &f.value.kind {
                    Kind::Leaf("string") => true,
                    Kind::Array(items) => items
                        .iter()
                        .all(|x| matches!(x.kind, Kind::Leaf("string"))),
                    _ => false,
                };
                if !ok {
                    return Some(format!(
                        "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > infra/conf: unknown format of a string list: {}",
                        &raw[f.value.start..f.value.end]
                    ));
                }
            }
        }
    }
    None
}

/// 反序列化期 `strategy` / `strategy.type` 的类型错误（官方
/// `Config.routing.balancers.N.strategy`，`type` 报 `conf.StrategyConfig` / `string`）。
/// 返回 `(偏移, 官方报错正文)`。
pub fn balancer_strategy_decode_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    let routing = field(&root, "routing")?;
    let balancers = field(routing, "balancers")?;
    let Kind::Array(items) = &balancers.kind else {
        return None;
    };
    for (idx, bal) in items.iter().enumerate() {
        let Some(st) = field(bal, "strategy") else {
            continue;
        };
        match &st.kind {
            Kind::Leaf("null") => {}
            Kind::Object(fields) => {
                if let Some(f) = fields.iter().find(|f| f.key == "type") {
                    let ty = &f.value;
                    if !matches!(ty.kind, Kind::Leaf("string") | Kind::Leaf("null")) {
                        return Some((
                            err_offset(ty),
                            format!(
                                "json: cannot unmarshal {} into Go struct field \
Config.routing.balancers.{idx}.strategy.type of type string",
                                kind_name(&ty.kind)
                            ),
                        ));
                    }
                }
            }
            other => {
                return Some((
                    err_offset(st),
                    format!(
                        "json: cannot unmarshal {} into Go struct field \
Config.routing.balancers.{idx}.strategy of type conf.StrategyConfig",
                        kind_name(other)
                    ),
                ))
            }
        }
    }
    None
}

/// `policy.levels` 相关类型错误。官方口径：
/// - `policy` / `policy.levels` 非对象 → `Go struct field Config.policy[.levels]`；
/// - 每个 level 的值非对象（null 允许）→ `into Config.policy.levels.N of type conf.Policy`（**没有** `Go struct field`）；
/// - 键不是 uint32 → `cannot unmarshal number KEY into … of type uint32`，位置取键 token 的结尾。
pub fn policy_decode_error(raw: &str) -> Option<(usize, String)> {
    let root = parse(raw)?;
    let Some(policy) = field(&root, "policy") else {
        return None;
    };
    match &policy.kind {
        Kind::Leaf("null") => return None,
        Kind::Object(_) => {}
        other => {
            return Some((
                err_offset(policy),
                format!(
                    "json: cannot unmarshal {} into Go struct field Config.policy of type conf.PolicyConfig",
                    kind_name(other)
                ),
            ))
        }
    }
    let Some(levels) = field(policy, "levels") else {
        return None;
    };
    let Kind::Object(entries) = &levels.kind else {
        if matches!(levels.kind, Kind::Leaf("null")) {
            return None;
        }
        return Some((
            err_offset(levels),
            format!(
                "json: cannot unmarshal {} into Go struct field Config.policy.levels of type map[uint32]*conf.Policy",
                kind_name(&levels.kind)
            ),
        ));
    };
    for e in entries {
        if e.key.parse::<u32>().is_err() {
            let digits = e.key.chars().all(|c| c.is_ascii_digit()) && !e.key.is_empty();
            // 官方实测：纯数字但超 uint32 上限、以及带小数点（如 "1.5"）的键，
            // 报错不带 `Go struct field ` 前缀；非数字键（"abc"、"‑1"）则带。
            let prefix = if digits || e.key.contains('.') { "" } else { "Go struct field " };
            return Some((
                e.key_end,
                format!(
                    "json: cannot unmarshal number {} into {prefix}Config.policy.levels.{} of type uint32",
                    e.key, e.key
                ),
            ));
        }
        match &e.value.kind {
            Kind::Leaf("null") | Kind::Object(_) => {}
            other => {
                return Some((
                    err_offset(&e.value),
                    format!(
                        "json: cannot unmarshal {} into Config.policy.levels.{} of type conf.Policy",
                        kind_name(other),
                        e.key
                    ),
                ))
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_match_official_sample() {
        // 与官方 `-test` 实测的两条样例逐字节一致。
        let a = r#"{"routing":{"balancers":[{"tag":"b1","selector":["proxy"],"strategy":5}]},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#;
        let (end, msg) = balancer_strategy_decode_error(a).unwrap();
        assert_eq!(line_char(a, end), Some((1, 70)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field \
Config.routing.balancers.0.strategy of type conf.StrategyConfig"
        );

        let b = r#"{"routing":{"balancers":[{"tag":"b1","selector":["proxy"],"strategy":{"type":5}}]},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#;
        let (end, msg) = balancer_strategy_decode_error(b).unwrap();
        assert_eq!(line_char(b, end), Some((1, 78)));
        assert_eq!(
            msg,
            "json: cannot unmarshal number into Go struct field \
Config.routing.balancers.0.strategy.type of type string"
        );
    }

    #[test]
    fn null_and_valid_strategies_pass() {
        let c = r#"{"routing":{"balancers":[{"tag":"b","selector":["p"],"strategy":null}],"rules":[]}}"#;
        assert!(balancer_strategy_decode_error(c).is_none());
        let d = r#"{"routing":{"balancers":[{"tag":"b","selector":["p"],"strategy":{"type":"random"}}]}}"#;
        assert!(balancer_strategy_decode_error(d).is_none());
    }

    #[test]
    fn second_balancer_index_and_array_kind() {
        let e = r#"{"routing":{"balancers":[
  {"tag":"b0","selector":["p"],"strategy":{}},
  {"tag":"b1","selector":["p"],"strategy":[]}
]}}"#;
        let (end, msg) = balancer_strategy_decode_error(e).unwrap();
        assert_eq!(msg, "json: cannot unmarshal array into Go struct field Config.routing.balancers.1.strategy of type conf.StrategyConfig");
        let (_l, _c) = line_char(e, end).unwrap();
        assert!(msg.contains("balancers.1"));
    }

    /// `policy` 解码期类型错误：文案与 `line/char` 都按录制用例的官方真值钉住
    /// （差分 `policy-decode-*`，批次 238）。
    #[test]
    fn policy_decode_errors_match_official() {
        const HEAD: &str = r#"{"log":{"loglevel":"warning"},"outbounds":[{"protocol":"freedom","tag":"proxy"}],"#;
        let cases: [(&str, usize, &str); 7] = [
            (
                r#""policy":5}"#,
                91,
                "json: cannot unmarshal number into Go struct field Config.policy of type conf.PolicyConfig",
            ),
            (
                r#""policy":{"levels":7}}"#,
                101,
                "json: cannot unmarshal number into Go struct field Config.policy.levels of type map[uint32]*conf.Policy",
            ),
            (
                r#""policy":{"levels":{"0":5}}}"#,
                106,
                "json: cannot unmarshal number into Config.policy.levels.0 of type conf.Policy",
            ),
            (
                r#""policy":{"levels":{"abc":{}}}}"#,
                106,
                "json: cannot unmarshal number abc into Go struct field Config.policy.levels.abc of type uint32",
            ),
            (
                r#""policy":{"levels":{"-1":{}}}}"#,
                105,
                "json: cannot unmarshal number -1 into Go struct field Config.policy.levels.-1 of type uint32",
            ),
            (
                r#""policy":{"levels":{"1.5":{}}}}"#,
                106,
                "json: cannot unmarshal number 1.5 into Config.policy.levels.1.5 of type uint32",
            ),
            (
                r#""policy":{"levels":{"4294967296":{}}}}"#,
                113,
                "json: cannot unmarshal number 4294967296 into Config.policy.levels.4294967296 of type uint32",
            ),
        ];
        for (tail, char_col, want) in cases {
            let raw = format!("{HEAD}{tail}");
            let (end, msg) = policy_decode_error(&raw).unwrap();
            assert_eq!(line_char(&raw, end), Some((1, char_col)), "tail={tail}");
            assert_eq!(msg, want, "tail={tail}");
        }
    }

    /// `null` 与合法形态都放行：map 值 `null`、`levels` 自身 `null`、`policy` 自身 `null`。
    #[test]
    fn policy_null_forms_pass() {
        for raw in [
            r#"{"policy":{"levels":{"0":null}}}"#,
            r#"{"policy":{"levels":null}}"#,
            r#"{"policy":null}"#,
            r#"{"policy":{"levels":{"0":{"statsUserUplink":true}}}}"#,
            r#"{"policy":{}}"#,
        ] {
            assert!(policy_decode_error(raw).is_none(), "raw={raw}");
        }
    }

    /// 顶层字段的解码期类型错误：文案与 `line/char` 按 `decode-*` 差分用例的官方真值钉住
    /// （批次 239）。数组元素（`Config.inbounds.0`）不带 `Go struct field ` 前缀。
    #[test]
    fn schema_decode_errors_match_official() {
        let cases: [(&str, usize, &str); 13] = [
            (
                r#"{"log":5,"outbounds":[{"protocol":"freedom"}]}"#,
                8,
                "json: cannot unmarshal number into Go struct field Config.log of type conf.LogConfig",
            ),
            (
                r#"{"log":{"loglevel":5},"outbounds":[{"protocol":"freedom"}]}"#,
                20,
                "json: cannot unmarshal number into Go struct field Config.log.loglevel of type string",
            ),
            (
                r#"{"inbounds":{},"outbounds":[{"protocol":"freedom"}]}"#,
                13,
                "json: cannot unmarshal object into Go struct field Config.inbounds of type []conf.InboundDetourConfig",
            ),
            (
                r#"{"inbounds":[5],"outbounds":[{"protocol":"freedom"}]}"#,
                14,
                "json: cannot unmarshal number into Config.inbounds.0 of type conf.InboundDetourConfig",
            ),
            (
                r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":5}],"outbounds":[{"protocol":"freedom"}]}"#,
                56,
                "json: cannot unmarshal number into Go struct field Config.inbounds.0.protocol of type string",
            ),
            (
                r#"{"inbounds":[{"port":1,"protocol":true}],"outbounds":[{"protocol":"freedom"}]}"#,
                38,
                "json: cannot unmarshal bool into Go struct field Config.inbounds.0.protocol of type string",
            ),
            (
                r#"{"outbounds":"x"}"#,
                16,
                "json: cannot unmarshal string into Go struct field Config.outbounds of type []conf.OutboundDetourConfig",
            ),
            (
                r#"{"outbounds":[5]}"#,
                15,
                "json: cannot unmarshal number into Config.outbounds.0 of type conf.OutboundDetourConfig",
            ),
            (
                r#"{"outbounds":[{"protocol":5}]}"#,
                27,
                "json: cannot unmarshal number into Go struct field Config.outbounds.0.protocol of type string",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"routing":5}"#,
                49,
                "json: cannot unmarshal number into Go struct field Config.routing of type conf.RouterConfig",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"routing":{"rules":{}}}"#,
                58,
                "json: cannot unmarshal object into Go struct field Config.routing.rules of type []jsontext.Value",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"dns":5}"#,
                45,
                "json: cannot unmarshal number into Go struct field Config.dns of type conf.DNSConfig",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom"}],"dns":{"servers":{}}}"#,
                56,
                "json: cannot unmarshal object into Go struct field Config.dns.servers of type []*conf.NameServerConfig",
            ),
        ];
        for (raw, char_col, want) in cases {
            let (end, msg) = schema_decode_error(raw).unwrap();
            assert_eq!(line_char(raw, end), Some((1, char_col)), "raw={raw}");
            assert_eq!(msg, want, "raw={raw}");
        }
        // 第一个错误优先：多个坏字段时取位置最靠前的那个。
        let multi = r#"{"log":5,"inbounds":5}"#;
        let (_, msg) = schema_decode_error(multi).unwrap();
        assert!(msg.contains("Config.log"), "msg={msg}");
    }

    /// `null` 与合法形态放行：顶层 `log`/`inbounds`/`outbounds`/`routing`/`dns` 及子字段。
    #[test]
    fn schema_null_forms_pass() {
        for raw in [
            r#"{"log":null,"outbounds":null}"#,
            r#"{"inbounds":null,"outbounds":null}"#,
            r#"{"outbounds":[null,{"protocol":"freedom"}]}"#,
            r#"{"routing":{"rules":null},"dns":{"servers":null}}"#,
            r#"{"inbounds":[{"protocol":null}],"outbounds":[{"protocol":null}]}"#,
            r#"{"log":{"loglevel":null}}"#,
            r#"{"routing":null,"dns":null}"#,
        ] {
            assert!(schema_decode_error(raw).is_none(), "raw={raw}");
        }
    }
}

#[cfg(test)]
mod rules_tests {
    use super::*;

    fn err(rule: &str) -> String {
        rules_build_error(&format!(r#"{{"routing":{{"rules":[{rule}]}}}}"#)).unwrap_or_default()
    }

    #[test]
    fn rules_build_errors_match_official() {
        assert!(err(r#"{"outboundTag": 5}"#).ends_with(
            "infra/conf: failed to build routing configuration > infra/conf: invalid router rule > \
json: cannot unmarshal number into Go struct field RouterRule.outboundTag of type string"
        ));
        assert!(err(r#"{"balancerTag": {}}"#)
            .contains("RouterRule.balancerTag of type string"));
        assert!(err(r#"{"domain": 5}"#).ends_with(
            "infra/conf: invalid field rule > infra/conf: unknown format of a string list: 5"
        ));
        assert!(err(r#"{"domain": ["x", 5]}"#)
            .ends_with("unknown format of a string list: [\"x\", 5]"));
        // tag 字段整体先于 string list
        assert!(err(r#"{"domain": 5, "outboundTag": 5}"#).contains("invalid router rule"));
        // 多个字段违规时按文档顺序取首个
        assert!(err(r#"{"ip": [1], "domain": [5]}"#).ends_with("a string list: [1]"));
        // 非字符串 type 与数字 port 都放行；null tag 交给 Build 期「neither」逻辑
        assert!(err(r#"{"type": 5, "domain": ["x"], "outboundTag": "proxy"}"#).is_empty());
        assert!(err(r#"{"port": 5, "outboundTag": "proxy"}"#).is_empty());
        assert!(err(r#"{"outboundTag": null}"#).is_empty());
        assert!(err(r#"{"network": ["tcp", "udp"], "outboundTag": "proxy"}"#).is_empty());
    }
}
