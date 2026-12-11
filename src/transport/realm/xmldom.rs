//! 极小 XML DOM：给 UPnP 的设备描述 / SOAP 应答解析用（批次 86 / 9-105）。
//!
//! 官方 go-nat 用 `github.com/beevik/etree`（完整 XML），离线环境没有可用的 XML crate，
//! 这里补一个只够用的实现：元素树 + 本地名匹配 + 文本、属性（忽略）、注释、CDATA、
//! XML 声明/DOCTYPE/PI 跳过，常见实体解码。目标是把 upnp 里原来的「字符串扫描」
//! 换成真正的树遍历，`deviceList` 嵌套与 `&amp;` 这类情形不再靠猜。

#[derive(Debug, Default, Clone)]
pub struct Element {
    /// 本地名（已去掉命名空间前缀）。
    pub name: String,
    pub text: String,
    pub children: Vec<Element>,
}

impl Element {
    /// 深度优先找第一个本地名命中的后代（含自身？不含——调用方一般从 root 找）。
    pub fn find(&self, name: &str) -> Option<&Element> {
        for c in &self.children {
            if c.name == name {
                return Some(c);
            }
            if let Some(found) = c.find(name) {
                return Some(found);
            }
        }
        None
    }

    /// 深度优先收集所有本地名命中的后代。
    pub fn find_all<'a>(&'a self, name: &str, out: &mut Vec<&'a Element>) {
        for c in &self.children {
            if c.name == name {
                out.push(c);
            }
            c.find_all(name, out);
        }
    }

    pub fn text_of(&self, name: &str) -> Option<&str> {
        self.find(name)
            .map(|e| e.text.trim())
            .filter(|t| !t.is_empty())
    }
}

fn local(name: &str) -> String {
    name.rsplit(':').next().unwrap_or(name).to_string()
}

/// 解码常见实体（`&amp;`/`&lt;`/`&gt;`/`&quot;`/`&apos;`/`&#NN;`/`&#xHH;`）。
fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(semi) = tail.find(';').filter(|e| *e <= 12) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..semi];
        let decoded = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                u32::from_str_radix(&ent[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[semi + 1..];
            }
            None => {
                // 未知实体原样保留（官方 etree 默认也会保留）
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// 解析整篇文档，返回根元素。
///
/// 宽容策略：标签不配对时截断（返回已解析的部分），不 panic——UPnP 描述来自网络，
/// 官方 etree 解析失败会直接放弃这台设备，rxray 侧由调用方按「找不到服务」处理。
pub fn parse(src: &str) -> Option<Element> {
    // 栈底是虚拟根，用来收集顶层元素。
    let mut stack: Vec<Element> = vec![Element {
        name: String::new(),
        ..Default::default()
    }];
    let mut rest = src;
    while let Some(lt) = rest.find('<') {
        let text = &rest[..lt];
        if !text.trim().is_empty() {
            // 文本只挂在当前元素上；混合内容（文本+子元素）里我们只关心纯文本叶子。
            if let Some(cur) = stack.last_mut() {
                cur.text.push_str(&unescape(text));
            }
        }
        let after = &rest[lt..];
        if let Some(body) = after.strip_prefix("<!--") {
            match body.find("-->") {
                Some(e) => rest = &body[e + 3..],
                None => break,
            }
            continue;
        }
        if let Some(body) = after.strip_prefix("<![CDATA[") {
            match body.find("]]>") {
                Some(e) => {
                    if let Some(cur) = stack.last_mut() {
                        cur.text.push_str(&body[..e]);
                    }
                    rest = &body[e + 3..];
                }
                None => break,
            }
            continue;
        }
        if after.starts_with("<?") || after.starts_with("<!") {
            match after.find('>') {
                Some(e) => rest = &after[e + 1..],
                None => break,
            }
            continue;
        }
        if let Some(body) = after.strip_prefix("</") {
            let Some(e) = body.find('>') else { break };
            let mut el = if stack.len() > 1 {
                stack.pop().unwrap()
            } else {
                break;
            };
            el.text = el.text.trim().to_string();
            if let Some(parent) = stack.last_mut() {
                parent.children.push(el);
            }
            rest = &body[e + 1..];
            continue;
        }
        let Some(e) = after.find('>') else { break };
        let head = &after[1..e];
        let self_closing = head.ends_with('/');
        let head_body = if self_closing {
            &head[..head.len() - 1]
        } else {
            head
        };
        let name_end = head_body
            .find(|c: char| c.is_whitespace())
            .unwrap_or(head_body.len());
        let raw_name = &head_body[..name_end];
        rest = &after[e + 1..];
        if raw_name.is_empty() {
            continue;
        }
        let el = Element {
            name: local(raw_name),
            text: String::new(),
            children: Vec::new(),
        };
        if self_closing {
            if let Some(parent) = stack.last_mut() {
                parent.children.push(el);
            }
        } else {
            stack.push(el);
        }
    }
    // 主循环正常结束时 rest 不含 '<'，即最后一个标签之后的残余纯文本
    // （典型场景：输入被截断、最后一个开标签未闭合）。未闭合的 CDATA/注释
    // 分支会 break 且 rest 仍含 '<'，此时不能把标记片段当文本追加。
    if !rest.contains('<') {
        let tail = rest.trim();
        if !tail.is_empty() {
            if let Some(cur) = stack.last_mut() {
                cur.text.push_str(&unescape(tail));
            }
        }
    }
    // 未闭合的尾元素逐层补回父节点
    while stack.len() > 1 {
        let mut el = stack.pop().unwrap();
        el.text = el.text.trim().to_string();
        if let Some(parent) = stack.last_mut() {
            parent.children.push(el);
        }
    }
    let mut doc = stack.pop()?;
    if doc.children.len() == 1 {
        Some(doc.children.remove(0))
    } else {
        doc.children.into_iter().next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_lookup_and_entities() {
        let xml = r#"<?xml version="1.0"?>
<!-- comment -->
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <URLBase>http://gw:8080/base/</URLBase>
  <device>
    <serviceList><service><serviceType>urn:x:Layer3Forwarding:1</serviceType></service></serviceList>
    <deviceList><device><serviceList><service>
      <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
      <controlURL>ctl&amp;x/IP</controlURL>
    </service></serviceList></device></deviceList>
  </device>
</root>"#;
        let root = parse(xml).unwrap();
        assert_eq!(root.name, "root");
        assert_eq!(root.text_of("URLBase"), Some("http://gw:8080/base/"));
        let mut svcs = Vec::new();
        root.find_all("service", &mut svcs);
        assert_eq!(svcs.len(), 2);
        assert_eq!(svcs[1].text_of("controlURL"), Some("ctl&x/IP"));
        assert!(root.find("nope").is_none());
    }

    #[test]
    fn cdata_self_closing_and_entities_decode() {
        let xml = r#"<a><b/><c><![CDATA[<raw & stuff>]]></c><d>&#65;&#x42;&nbsp;</d></a>"#;
        let root = parse(xml).unwrap();
        assert_eq!(root.find("b").map(|e| e.text.as_str()), Some(""));
        assert_eq!(root.find("c").unwrap().text, "<raw & stuff>");
        // 未知实体保留字面量
        assert_eq!(root.find("d").unwrap().text, "AB&nbsp;");
    }

    #[test]
    fn local_name_strips_namespace_prefix() {
        assert_eq!(local("ns:tag"), "tag");
        assert_eq!(local("tag"), "tag");
        // 多个冒号只取最后一段（与 rsplit(':').next() 一致）
        assert_eq!(local("a:b:c"), "c");
    }

    #[test]
    fn unescape_named_and_numeric_entities() {
        assert_eq!(unescape("plain text"), "plain text");
        assert_eq!(unescape("a&amp;b"), "a&b");
        assert_eq!(unescape("&lt;&gt;&quot;&apos;"), "<>\"'");
        assert_eq!(unescape("&#65;"), "A");
        assert_eq!(unescape("&#x42;"), "B");
        assert_eq!(unescape("&#X43;"), "C");
    }

    #[test]
    fn unescape_malformed_entities_kept_literal() {
        // 未知命名实体原样保留
        assert_eq!(unescape("&unknown;"), "&unknown;");
        // 十进制越界（u32 解析失败）原样保留
        assert_eq!(unescape("&#999999999;"), "&#999999999;");
        // 十六进制非法字符原样保留
        assert_eq!(unescape("&#xZZ;"), "&#xZZ;");
        // 缺分号：按字面量保留
        assert_eq!(unescape("&amp"), "&amp");
        // 末尾孤立 & 不丢字符
        assert_eq!(unescape("trailing&"), "trailing&");
        // 无 & 快路径
        assert_eq!(unescape("no entities"), "no entities");
    }

    #[test]
    fn find_does_not_include_self_and_text_of_trims() {
        let xml = r#"<root><a>  <b>   </b><c>val</c></a></root>"#;
        let root = parse(xml).unwrap();
        // find 只搜后代，不含自身
        assert!(root.find("root").is_none());
        let a = root.find("a").unwrap();
        // 纯空白叶子 trim 后为空，text_of 返回 None
        assert_eq!(a.text_of("b"), None);
        assert_eq!(a.text_of("c"), Some("val"));
        assert!(a.text_of("missing").is_none());
    }

    #[test]
    fn parse_ignores_attributes_and_namespace_prefix() {
        let xml = r#"<ns:root id="1" xmlns:ns="urn:x"><ns:item x="2">hi</ns:item></ns:root>"#;
        let root = parse(xml).unwrap();
        assert_eq!(root.name, "root");
        let item = root.find("item").unwrap();
        assert_eq!(item.name, "item");
        assert_eq!(item.text, "hi");
    }

    #[test]
    fn parse_mixed_content_concatenates_text() {
        let xml = "<a>hi<b>x</b>there</a>";
        let root = parse(xml).unwrap();
        assert_eq!(root.name, "a");
        // 子元素前后的文本都挂在父元素上，按出现顺序拼接
        assert_eq!(root.text, "hithere");
        assert_eq!(root.find("b").unwrap().text, "x");
    }

    #[test]
    fn parse_tolerates_unclosed_and_multiple_roots() {
        // 未闭合标签：返回已解析部分，不 panic
        let root = parse("<a><b>text").unwrap();
        assert_eq!(root.name, "a");
        assert_eq!(root.find("b").unwrap().text, "text");

        // 多个顶层元素：取第一个（与官方 etree 单根语义近似的宽容回落）
        let root = parse("<a/><b/>").unwrap();
        assert_eq!(root.name, "a");

        // 空输入 / 纯空白返回 None
        assert!(parse("").is_none());
        assert!(parse("   \n ").is_none());
    }

    #[test]
    fn parse_unclosed_cdata_and_comment_do_not_panic() {
        // CDATA 未闭合：截断返回已解析元素
        let root = parse("<a><![CDATA[raw").unwrap();
        assert_eq!(root.name, "a");
        // 注释未闭合：同样截断
        let root2 = parse("<a><!-- comment").unwrap();
        assert_eq!(root2.name, "a");
    }
}
