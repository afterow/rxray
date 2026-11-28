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

pub enum Kind {
    Object(Vec<(String, Node)>),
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
                    let key = String::from_utf8_lossy(&self.b[start + 1..self.i - 1]).into_owned();
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let v = self.value()?;
                    fields.push((key, v));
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
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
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
                if let Some((_, ty)) = fields.iter().find(|(k, _)| k == "type") {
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
}
