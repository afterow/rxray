//! 最小 DNS 报文编解码（只覆盖 xdns 用到的部分，等价 `golang.org/x/net/dns/dnsmessage`）。
//!
//! 官方 `xdns` 用 `dnsmessage.Message.AppendPack` / `Unpack`，其 `Name.Data` 是
//! **点分文本形式**（每个 label 后带 `.`，不含终止零），`Name.Length` 就是这段文本的字节数。
//! 打包时本实现**不做名字压缩**（官方解析器能读未压缩的包），解析时必须支持指针压缩。

use std::fmt;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_INET: u16 = 1;

pub const RCODE_SUCCESS: u8 = 0;
pub const RCODE_FORMAT_ERROR: u8 = 1;
pub const RCODE_NAME_ERROR: u8 = 3;
pub const RCODE_NOT_IMPLEMENTED: u8 = 4;

/// DNS 名字（点分文本形式，含末尾点，不含终止零）。长度语义与官方 `Name.Length` 一致。
#[derive(Clone, PartialEq, Eq)]
pub struct Name {
    data: Vec<u8>,
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", String::from_utf8_lossy(&self.data))
    }
}

impl Name {
    /// 等价 `dnsmessage.NewName(s)`：要求以 `.` 结尾。
    pub fn new(s: &str) -> Result<Self, String> {
        if !s.ends_with('.') {
            return Err("domain must end with a dot".to_string());
        }
        if s.len() > 255 {
            return Err("domain too long".to_string());
        }
        if s == "." {
            return Ok(Self { data: vec![b'.'] });
        }
        let raw = s.as_bytes();
        let mut data = Vec::with_capacity(raw.len());
        let mut label_len = 0usize;
        let mut i = 0usize;
        while i < raw.len() {
            let c = raw[i];
            if c == b'\\' {
                if i + 1 >= raw.len() {
                    return Err("bad escape".to_string());
                }
                data.push(c);
                data.push(raw[i + 1]);
                label_len += 1;
                i += 2;
                continue;
            }
            if c == b'.' {
                if label_len == 0 {
                    return Err("empty label".to_string());
                }
                if label_len > 63 {
                    return Err("label too long".to_string());
                }
                data.push(c);
                label_len = 0;
                i += 1;
                continue;
            }
            data.push(c);
            label_len += 1;
            i += 1;
        }
        Ok(Self { data })
    }

    /// 由已构造好的点分文本直接建（调用方保证格式合法）。
    pub fn from_text(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// 逐字节 ASCII 大写（只用于测试/展示）。
    pub fn to_ascii_uppercase(&self) -> Vec<u8> {
        self.data.to_ascii_uppercase()
    }

    pub fn root() -> Self {
        Self { data: vec![b'.'] }
    }

    /// 官方 `Name.Length`。
    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// 去掉末尾点后的展示形式（`dnsmessage.Name.String()` 保留末尾点）。
    pub fn display(&self) -> String {
        String::from_utf8_lossy(&self.data).to_string()
    }

    /// 拆成 label 序列（处理 `\\.` 转义，丢弃空 label）。
    fn labels(&self) -> Vec<Vec<u8>> {
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut cur: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < self.data.len() {
            let c = self.data[i];
            if c == b'\\' && i + 1 < self.data.len() {
                cur.push(self.data[i + 1]);
                i += 2;
                continue;
            }
            if c == b'.' {
                if !cur.is_empty() {
                    labels.push(std::mem::take(&mut cur));
                }
                i += 1;
                continue;
            }
            cur.push(c);
            i += 1;
        }
        if !cur.is_empty() {
            labels.push(cur);
        }
        labels
    }

    /// 按 RFC 1035 做名字压缩：命中已记录的后缀就写指针，否则写本段 label 并登记偏移。
    fn pack_compressed(&self, out: &mut Vec<u8>, table: &mut Vec<(Vec<u8>, u16)>) {
        let labels = self.labels();
        for k in 0..labels.len() {
            let mut key = Vec::new();
            for (i, l) in labels[k..].iter().enumerate() {
                if i > 0 {
                    key.push(b'.');
                }
                key.extend_from_slice(l);
            }
            if let Some(off) = table.iter().find(|(t, _)| *t == key).map(|(_, o)| *o) {
                out.push(0xC0 | ((off >> 8) as u8 & 0x3F));
                out.push((off & 0xFF) as u8);
                return;
            }
            table.push((key, out.len() as u16));
            out.push(labels[k].len() as u8);
            out.extend_from_slice(&labels[k]);
        }
        out.push(0);
    }

    /// 打包成 wire 形式（不压缩）。
    fn pack(&self, out: &mut Vec<u8>) {
        if self.data == b"." {
            out.push(0);
            return;
        }
        let mut i = 0usize;
        let mut label_start = out.len();
        out.push(0); // 占位，稍后填长度
        let mut label_len = 0usize;
        while i < self.data.len() {
            let c = self.data[i];
            if c == b'\\' && i + 1 < self.data.len() {
                // 转义字符：按原字节写回（官方 packDomainName 会吃掉反斜杠）
                let next = self.data[i + 1];
                out.push(next);
                label_len += 1;
                i += 2;
                continue;
            }
            if c == b'.' {
                out[label_start] = label_len as u8;
                label_start = out.len();
                out.push(0);
                label_len = 0;
                i += 1;
                continue;
            }
            out.push(c);
            label_len += 1;
            i += 1;
        }
        out[label_start] = label_len as u8;
        // 末尾的占位就是终止零（label_len == 0 的那次 push）
        if *out.last().unwrap() != 0 || label_len != 0 {
            out.push(0);
        }
    }
}

/// DNS 报文头。
#[derive(Clone, Debug, Default)]
pub struct Header {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: u8,
}

#[derive(Clone, Debug)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug)]
pub enum RData {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Cname(Name),
    Txt(Vec<Vec<u8>>),
    /// OPT：`class` 是 UDP 载荷上限，`ttl` 是扩展 RCODE/version/flags。
    Opt,
    Unknown(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Resource {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: RData,
}

#[derive(Clone, Debug, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Resource>,
    pub authorities: Vec<Resource>,
    pub additionals: Vec<Resource>,
}

impl Message {
    /// 等价 `msg.AppendPack(buf)`。不压缩名字（官方解析器兼容）。
    pub fn pack(&self) -> Vec<u8> {
        self.pack_impl(false)
    }

    /// 压缩版打包：Answer 里的名字会复用 question 名的偏移（把 4.6KB 级应答压到 2KB 级，
    /// 否则超过官方客户端 4096 的接收缓冲，会被截断到 Unpack 失败）。
    pub fn pack_compressed(&self) -> Vec<u8> {
        self.pack_impl(true)
    }

    fn pack_impl(&self, compress: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        let mut table: Vec<(Vec<u8>, u16)> = Vec::new();
        out.extend_from_slice(&self.header.id.to_be_bytes());
        let mut flags: u16 = 0;
        if self.header.response {
            flags |= 1 << 15;
        }
        flags |= (self.header.opcode as u16 & 0x0F) << 11;
        if self.header.authoritative {
            flags |= 1 << 10;
        }
        if self.header.truncated {
            flags |= 1 << 9;
        }
        if self.header.recursion_desired {
            flags |= 1 << 8;
        }
        if self.header.recursion_available {
            flags |= 1 << 7;
        }
        flags |= self.header.rcode as u16 & 0x0F;
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additionals.len() as u16).to_be_bytes());
        for q in &self.questions {
            if compress {
                q.name.pack_compressed(&mut out, &mut table);
            } else {
                q.name.pack(&mut out);
            }
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rr in self.answers.iter().chain(self.authorities.iter()) {
            pack_resource(rr, &mut out, compress.then_some(&mut table));
        }
        for rr in &self.additionals {
            pack_resource(rr, &mut out, None);
        }
        out
    }

    /// 等价 `msg.Unpack(buf)`：支持名字指针压缩。
    pub fn unpack(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < 12 {
            return Err("short message".to_string());
        }
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let header = Header {
            id: u16::from_be_bytes([buf[0], buf[1]]),
            response: flags & (1 << 15) != 0,
            opcode: ((flags >> 11) & 0x0F) as u8,
            authoritative: flags & (1 << 10) != 0,
            truncated: flags & (1 << 9) != 0,
            recursion_desired: flags & (1 << 8) != 0,
            recursion_available: flags & (1 << 7) != 0,
            rcode: (flags & 0x0F) as u8,
        };
        let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        let ar = u16::from_be_bytes([buf[10], buf[11]]) as usize;
        let mut off = 12usize;
        let mut questions = Vec::with_capacity(qd);
        for _ in 0..qd {
            let (name, next) = read_name(buf, off, 0)?;
            off = next;
            if off + 4 > buf.len() {
                return Err("truncated question".to_string());
            }
            let qtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let qclass = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
            off += 4;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        let (answers, off) = read_resources(buf, off, an)?;
        let (authorities, off) = read_resources(buf, off, ns)?;
        let (additionals, _) = read_resources(buf, off, ar)?;
        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }
}

fn pack_resource(rr: &Resource, out: &mut Vec<u8>, mut table: Option<&mut Vec<(Vec<u8>, u16)>>) {
    match table.as_deref_mut() {
        Some(t) => rr.name.pack_compressed(out, t),
        None => rr.name.pack(out),
    }
    out.extend_from_slice(&rr.rtype.to_be_bytes());
    out.extend_from_slice(&rr.class.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    let len_pos = out.len();
    out.extend_from_slice(&[0, 0]);
    let body_start = out.len();
    match &rr.rdata {
        RData::A(a) => out.extend_from_slice(a),
        RData::Aaaa(a) => out.extend_from_slice(a),
        RData::Cname(n) => match table {
            Some(t) => n.pack_compressed(out, t),
            None => n.pack(out),
        },
        RData::Txt(strings) => {
            for s in strings {
                let s = &s[..s.len().min(255)];
                out.push(s.len() as u8);
                out.extend_from_slice(s);
            }
        }
        RData::Opt => {}
        RData::Unknown(raw) => out.extend_from_slice(raw),
    }
    let rdlen = (out.len() - body_start) as u16;
    out[len_pos..len_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
}

fn read_resources(
    buf: &[u8],
    mut off: usize,
    count: usize,
) -> Result<(Vec<Resource>, usize), String> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let (name, next) = read_name(buf, off, 0)?;
        off = next;
        if off + 10 > buf.len() {
            return Err("truncated resource".to_string());
        }
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let class = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let ttl = u32::from_be_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() {
            return Err("truncated rdata".to_string());
        }
        let rdata = match rtype {
            TYPE_A if rdlen == 4 => RData::A([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]),
            TYPE_AAAA if rdlen == 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&buf[off..off + 16]);
                RData::Aaaa(a)
            }
            TYPE_CNAME => RData::Cname(read_name(buf, off, 0)?.0),
            TYPE_TXT => {
                let mut strings = Vec::new();
                let mut p = off;
                let end = off + rdlen;
                while p < end {
                    let n = buf[p] as usize;
                    p += 1;
                    if p + n > end {
                        return Err("bad txt".to_string());
                    }
                    strings.push(buf[p..p + n].to_vec());
                    p += n;
                }
                RData::Txt(strings)
            }
            TYPE_OPT => RData::Opt,
            _ => RData::Unknown(buf[off..off + rdlen].to_vec()),
        };
        off += rdlen;
        out.push(Resource {
            name,
            rtype,
            class,
            ttl,
            rdata,
        });
    }
    Ok((out, off))
}

/// 读名字，支持 `0xC0` 指针压缩（返回「下一个字节的位置」只对当前段有意义）。
fn read_name(buf: &[u8], start: usize, depth: usize) -> Result<(Name, usize), String> {
    if depth > 8 {
        return Err("compression loop".to_string());
    }
    let mut text = Vec::new();
    let mut p = start;
    let mut next = None;
    loop {
        if p >= buf.len() {
            return Err("truncated name".to_string());
        }
        let b = buf[p];
        if b & 0xC0 == 0xC0 {
            if p + 1 >= buf.len() {
                return Err("truncated pointer".to_string());
            }
            let ptr = (((b as usize) & 0x3F) << 8) | buf[p + 1] as usize;
            if next.is_none() {
                next = Some(p + 2);
            }
            let (suffix, _) = read_name(buf, ptr, depth + 1)?;
            text.extend_from_slice(suffix.data());
            return Ok((Name { data: text }, next.unwrap_or(p + 2)));
        }
        if b == 0 {
            if text.is_empty() {
                text.push(b'.');
            }
            return Ok((Name { data: text }, next.unwrap_or(p + 1)));
        }
        let len = b as usize;
        if len > 63 || p + 1 + len > buf.len() {
            return Err("bad label".to_string());
        }
        for &c in &buf[p + 1..p + 1 + len] {
            match c {
                b'.' | b'\\' => {
                    text.push(b'\\');
                    text.push(c);
                }
                _ => text.push(c),
            }
        }
        text.push(b'.');
        p += 1 + len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        Name::new(s).expect("测试域名应合法")
    }

    // ---------- Name 构造与访问 ----------

    #[test]
    fn name_new_requires_trailing_dot() {
        assert!(Name::new("example.com").is_err());
        assert!(Name::new("example.com.").is_ok());
    }

    #[test]
    fn name_root_and_accessors() {
        let root = Name::new(".").unwrap();
        assert_eq!(root.data(), b".");
        assert_eq!(root.len(), 1);
        assert!(!root.is_empty());
        assert_eq!(Name::root().data(), b".");
        // display 保留末尾点（与 dnsmessage.Name.String 一致）。
        assert_eq!(name("www.example.com.").display(), "www.example.com.");
    }

    #[test]
    fn name_new_rejects_bad_labels() {
        // 连续点 / 开头点 → 空 label。
        assert!(Name::new("a..b.").is_err());
        assert!(Name::new(".a.").is_err());
        // 单个 label 超过 63 字节。
        let long_label = format!("{}.", "a".repeat(64));
        assert!(Name::new(&long_label).is_err());
        // 整体超过 255 字节。
        let too_long = format!("{}.", "a".repeat(256));
        assert!(Name::new(&too_long).is_err());
    }

    #[test]
    fn name_ascii_uppercase() {
        let n = name("Ww.Example.COM.");
        assert_eq!(n.to_ascii_uppercase(), b"WW.EXAMPLE.COM.");
    }

    #[test]
    fn name_labels_treats_escaped_dot_as_data() {
        // `\.` 是转义点，不得作为 label 分隔符。
        let n = name(r"a\.b.example.");
        assert_eq!(n.labels(), vec![b"a.b".to_vec(), b"example".to_vec()]);
    }

    // ---------- 非压缩 wire 打包 ----------

    #[test]
    fn name_pack_uncompressed_wire() {
        let mut out = Vec::new();
        name("www.example.com.").pack(&mut out);
        assert_eq!(
            out,
            vec![
                3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
                b'm', 0,
            ]
        );
    }

    #[test]
    fn name_pack_root_is_single_zero() {
        let mut out = Vec::new();
        Name::root().pack(&mut out);
        assert_eq!(out, vec![0]);
    }

    // ---------- Message 头与往返 ----------

    #[test]
    fn message_pack_header_flags_and_counts() {
        let msg = Message {
            header: Header {
                id: 0x1234,
                response: true,
                recursion_desired: true,
                rcode: RCODE_NAME_ERROR,
                ..Header::default()
            },
            ..Message::default()
        };
        let packed = msg.pack();
        assert_eq!(&packed[0..2], &[0x12, 0x34]);
        // QR=1, RD=1, rcode=3 → 0x8103。
        assert_eq!(&packed[2..4], &[0x81, 0x03]);
        assert_eq!(&packed[4..12], &[0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(packed.len(), 12);
    }

    #[test]
    fn message_question_roundtrip() {
        let msg = Message {
            header: Header {
                id: 0xabcd,
                recursion_desired: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: name("example.com."),
                qtype: TYPE_A,
                qclass: CLASS_INET,
            }],
            ..Message::default()
        };
        let packed = msg.pack();
        let decoded = Message::unpack(&packed).expect("应能解包");
        assert_eq!(decoded.header.id, 0xabcd);
        assert!(decoded.header.recursion_desired);
        assert!(!decoded.header.response);
        assert_eq!(decoded.questions.len(), 1);
        let q = &decoded.questions[0];
        assert_eq!(q.name, name("example.com."));
        assert_eq!(q.qtype, TYPE_A);
        assert_eq!(q.qclass, CLASS_INET);
    }

    #[test]
    fn message_all_rdata_variants_roundtrip() {
        let msg = Message {
            header: Header {
                id: 1,
                response: true,
                rcode: RCODE_SUCCESS,
                ..Header::default()
            },
            questions: vec![Question {
                name: name("a.example."),
                qtype: TYPE_A,
                qclass: CLASS_INET,
            }],
            answers: vec![
                Resource {
                    name: name("a.example."),
                    rtype: TYPE_A,
                    class: CLASS_INET,
                    ttl: 300,
                    rdata: RData::A([1, 2, 3, 4]),
                },
                Resource {
                    name: name("b.example."),
                    rtype: TYPE_AAAA,
                    class: CLASS_INET,
                    ttl: 60,
                    rdata: RData::Aaaa([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                },
                Resource {
                    name: name("c.example."),
                    rtype: TYPE_CNAME,
                    class: CLASS_INET,
                    ttl: 120,
                    rdata: RData::Cname(name("target.example.")),
                },
                Resource {
                    name: name("d.example."),
                    rtype: TYPE_TXT,
                    class: CLASS_INET,
                    ttl: 1,
                    rdata: RData::Txt(vec![b"hello".to_vec(), b"world".to_vec()]),
                },
                Resource {
                    name: Name::root(),
                    rtype: TYPE_OPT,
                    class: 4096,
                    ttl: 0,
                    rdata: RData::Opt,
                },
                Resource {
                    name: name("e.example."),
                    rtype: 999,
                    class: CLASS_INET,
                    ttl: 7,
                    rdata: RData::Unknown(vec![0xaa, 0xbb]),
                },
            ],
            ..Message::default()
        };
        let packed = msg.pack();
        let decoded = Message::unpack(&packed).expect("全 RData 往返应成功");
        assert_eq!(decoded.answers.len(), 6);
        assert!(matches!(&decoded.answers[0].rdata, RData::A([1, 2, 3, 4])));
        assert!(
            matches!(&decoded.answers[1].rdata, RData::Aaaa(a) if a == &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert!(
            matches!(&decoded.answers[2].rdata, RData::Cname(n) if n == &name("target.example."))
        );
        assert!(
            matches!(&decoded.answers[3].rdata, RData::Txt(v) if v == &[b"hello".to_vec(), b"world".to_vec()])
        );
        assert!(matches!(&decoded.answers[4].rdata, RData::Opt));
        assert_eq!(decoded.answers[4].class, 4096);
        assert!(matches!(&decoded.answers[5].rdata, RData::Unknown(raw) if raw == &[0xaa, 0xbb]));
        // TTL 与名字也应保留。
        assert_eq!(decoded.answers[0].ttl, 300);
        assert_eq!(decoded.answers[2].name, name("c.example."));
    }

    #[test]
    fn message_compressed_pack_roundtrip_and_shorter() {
        let msg = Message {
            header: Header {
                id: 7,
                response: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: name("www.example.com."),
                qtype: TYPE_A,
                qclass: CLASS_INET,
            }],
            answers: vec![Resource {
                // 与 question 同名，压缩打包应复用偏移指针。
                name: name("www.example.com."),
                rtype: TYPE_A,
                class: CLASS_INET,
                ttl: 300,
                rdata: RData::A([1, 2, 3, 4]),
            }],
            ..Message::default()
        };
        let plain = msg.pack();
        let compressed = msg.pack_compressed();
        assert!(compressed.len() < plain.len(), "压缩包应更短");
        let decoded = Message::unpack(&compressed).expect("压缩包应可解包");
        assert_eq!(decoded.questions[0].name, name("www.example.com."));
        assert_eq!(decoded.answers[0].name, name("www.example.com."));
        assert!(matches!(&decoded.answers[0].rdata, RData::A([1, 2, 3, 4])));
    }

    // ---------- 错误路径 ----------

    #[test]
    fn unpack_rejects_short_message() {
        assert!(Message::unpack(&[0u8; 11]).is_err());
        assert!(Message::unpack(&[]).is_err());
    }

    #[test]
    fn unpack_rejects_truncated_question_and_resource() {
        // qd=1 但没有任何 question 字节。
        let mut buf = vec![0u8; 12];
        buf[4..6].copy_from_slice(&1u16.to_be_bytes());
        assert!(Message::unpack(&buf).is_err());

        // an=1，资源名只有根终止零，缺 10 字节固定头。
        let mut buf = vec![0u8; 13];
        buf[6..8].copy_from_slice(&1u16.to_be_bytes());
        buf[12] = 0;
        assert!(Message::unpack(&buf).is_err());

        // an=1，固定头声称 rdlen=100，但缓冲不足。
        let mut buf = vec![0u8; 23];
        buf[6..8].copy_from_slice(&1u16.to_be_bytes());
        buf[12] = 0; // 根名
        buf[13..15].copy_from_slice(&TYPE_A.to_be_bytes());
        buf[15..17].copy_from_slice(&CLASS_INET.to_be_bytes());
        buf[17..21].copy_from_slice(&300u32.to_be_bytes());
        buf[21..23].copy_from_slice(&100u16.to_be_bytes()); // rdlen 越界
        assert!(Message::unpack(&buf).is_err());
    }

    #[test]
    fn read_name_rejects_compression_loop_and_bad_pointer() {
        // 自引用指针 0xC000 指向偏移 0 自身，递归应被 depth 上限拦截。
        let loop_buf = [0xC0, 0x00];
        assert!(read_name(&loop_buf, 0, 0).is_err());

        // 指针指向缓冲之外。
        let bad_ptr = [0xC0, 0xFF];
        assert!(read_name(&bad_ptr, 0, 0).is_err());
    }

    #[test]
    fn txt_bad_length_is_rejected() {
        // 一条 TXT 资源：rdlen=3，首段声明长度 5 但只剩 2 字节。
        let mut buf = vec![0u8; 12 + 1 + 10 + 3];
        buf[6..8].copy_from_slice(&1u16.to_be_bytes()); // an=1
        buf[12] = 0; // 资源名 = 根
        let off = 13;
        buf[off..off + 2].copy_from_slice(&TYPE_TXT.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&CLASS_INET.to_be_bytes());
        buf[off + 4..off + 8].copy_from_slice(&0u32.to_be_bytes());
        buf[off + 8..off + 10].copy_from_slice(&3u16.to_be_bytes()); // rdlen
        buf[off + 10] = 5; // 声明 5 字节
        buf[off + 11] = b'a';
        buf[off + 12] = b'b';
        assert!(Message::unpack(&buf).is_err());
    }

    #[test]
    fn a_with_wrong_rdlen_falls_back_to_unknown() {
        // rtype=A 但 rdlen=3（非 4），守卫不匹配，按 Unknown 原始字节保留。
        let mut buf = vec![0u8; 12 + 1 + 10 + 3];
        buf[6..8].copy_from_slice(&1u16.to_be_bytes());
        buf[12] = 0;
        let off = 13;
        buf[off..off + 2].copy_from_slice(&TYPE_A.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&CLASS_INET.to_be_bytes());
        buf[off + 4..off + 8].copy_from_slice(&0u32.to_be_bytes());
        buf[off + 8..off + 10].copy_from_slice(&3u16.to_be_bytes());
        buf[off + 10..off + 13].copy_from_slice(&[0x01, 0x02, 0x03]);
        let msg = Message::unpack(&buf).expect("长度不符的 A 不应导致整包失败");
        assert_eq!(msg.answers.len(), 1);
        assert!(matches!(&msg.answers[0].rdata, RData::Unknown(raw) if raw == &[0x01, 0x02, 0x03]));
    }
}
