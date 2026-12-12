//! 官方 `xdns/resp.go` 的上半部分：把这些 DNS 查询的应答编码 / 解码。

use std::sync::Arc;

use super::dns::{
    Message, Name, RData, Resource, CLASS_INET, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_OPT, TYPE_TXT,
};
use super::domain::Domain;

#[derive(Debug)]
pub struct Resp {
    msg: Message,
    domain: Arc<Domain>,
    edns0: u16,
    pub cap: usize,
}

impl Resp {
    /// 官方 `NewResp`：请求报文按问题类型算出应答容量 `cap`；响应报文 `cap = 0`。
    pub fn new(msg: &Message, domain: Arc<Domain>, edns0: u16) -> Self {
        if msg.header.response {
            return Self {
                msg: msg.clone(),
                domain,
                edns0,
                cap: 0,
            };
        }
        // 官方用 Go 的 `int` 做这套减法，负数会保留下来（调用方按 `cap <= 0` 判空应答）；
        // 这里统一用 i64 计算，最后夹到 0，避免 `usize` 下溢 panic。
        let size = edns0.max(512).min(domain.edns0.max(512)) as i64;
        let q = &msg.questions[0];
        let mut left = size - 12 - q.name.len() as i64 - 1 - 2 - 2;
        if edns0 > 0 {
            left -= 1 + 2 + 2 + 4 + 2;
        }
        let cap64 = match q.qtype {
            TYPE_A => {
                let single = 2 + 2 + 2 + 4 + 2 + 4;
                let mut n = left / single;
                if n > 255 {
                    n = 255;
                }
                4 * n - n - 1
            }
            TYPE_CNAME => {
                let single = 2 + 2 + 2 + 4 + 2 + domain.len_max as i64;
                let mut n = left / single;
                if n > 255 {
                    n = 255;
                }
                domain.cap as i64 * n - n - 1
            }
            TYPE_TXT => {
                left -= 2 + 2 + 2 + 4 + 2;
                let single = 255i64;
                let n = left / single;
                let m = left % single;
                let mut cap = 255 * n - n;
                if m > 1 {
                    cap += m - 1;
                }
                cap
            }
            TYPE_AAAA => {
                let single = 2 + 2 + 2 + 4 + 2 + 16;
                let mut n = left / single;
                if n > 255 {
                    n = 255;
                }
                16 * n - n - 1
            }
            _ => 0,
        };
        let cap = cap64.max(0) as usize;
        Self {
            msg: msg.clone(),
            domain,
            edns0,
            cap,
        }
    }

    /// 官方 `Resp.Encode`：把待发数据切成若干 Answer（最后一片带 `0xC0` 标记），
    /// 再按问题类型装成 A / CNAME / TXT / AAAA 应答。
    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        let mut msg = self.msg.clone();
        let q = &msg.questions[0];
        let qname = q.name.clone();
        let qtype = q.qtype;
        msg.header = super::dns::Header {
            id: msg.header.id,
            response: true,
            authoritative: true,
            rcode: super::dns::RCODE_SUCCESS,
            ..Default::default()
        };
        msg.answers.clear();
        msg.authorities.clear();
        msg.additionals.clear();
        let mut rest = data;
        match qtype {
            TYPE_A => {
                let mut frag_n = if rest.is_empty() { 0 } else { 1 };
                if rest.len() as i64 - 2 > 0 {
                    frag_n += (rest.len() - 2) / 3;
                    if !(rest.len() - 2).is_multiple_of(3) {
                        frag_n += 1;
                    }
                }
                for i in 0..frag_n {
                    let mut a = [0u8; 4];
                    a[0] = i as u8;
                    if i == 0 {
                        a[1] = frag_n as u8;
                        let n = rest.len().min(2);
                        a[2..2 + n].copy_from_slice(&rest[..n]);
                        rest = &rest[n..];
                    } else {
                        let n = rest.len().min(3);
                        a[1..1 + n].copy_from_slice(&rest[..n]);
                        rest = &rest[n..];
                    }
                    msg.answers.push(Resource {
                        name: qname.clone(),
                        rtype: TYPE_A,
                        class: CLASS_INET,
                        ttl: 60,
                        rdata: RData::A(a),
                    });
                }
            }
            TYPE_CNAME => {
                let cap = self.domain.cap;
                let mut frag_n = if rest.is_empty() { 0 } else { 1 };
                if rest.len() as i64 - (cap as i64 - 2) > 0 {
                    frag_n += (rest.len() - (cap - 2)) / (cap - 1);
                    if !(rest.len() - (cap - 2)).is_multiple_of(cap - 1) {
                        frag_n += 1;
                    }
                }
                for i in 0..frag_n {
                    let mut buf = vec![0u8; cap];
                    buf[0] = i as u8;
                    let n;
                    if i == 0 {
                        buf[1] = frag_n as u8;
                        n = rest.len().min(cap - 2);
                        buf[2..2 + n].copy_from_slice(&rest[..n]);
                        rest = &rest[n..];
                        msg.answers.push(Resource {
                            name: qname.clone(),
                            rtype: TYPE_CNAME,
                            class: CLASS_INET,
                            ttl: 60,
                            rdata: RData::Cname(self.domain.encode(&buf[..2 + n])),
                        });
                    } else {
                        n = rest.len().min(cap - 1);
                        buf[1..1 + n].copy_from_slice(&rest[..n]);
                        rest = &rest[n..];
                        msg.answers.push(Resource {
                            name: qname.clone(),
                            rtype: TYPE_CNAME,
                            class: CLASS_INET,
                            ttl: 60,
                            rdata: RData::Cname(self.domain.encode(&buf[..1 + n])),
                        });
                    }
                }
            }
            TYPE_TXT => {
                let mut strings = Vec::new();
                while !rest.is_empty() {
                    let size = rest.len().min(255);
                    strings.push(rest[..size].to_vec());
                    rest = &rest[size..];
                }
                msg.answers.push(Resource {
                    name: qname.clone(),
                    rtype: TYPE_TXT,
                    class: CLASS_INET,
                    ttl: 60,
                    rdata: RData::Txt(strings),
                });
            }
            TYPE_AAAA => {
                let mut frag_n = if rest.is_empty() { 0 } else { 1 };
                if rest.len() as i64 - 14 > 0 {
                    frag_n += (rest.len() - 14) / 15;
                    if !(rest.len() - 14).is_multiple_of(15) {
                        frag_n += 1;
                    }
                }
                for i in 0..frag_n {
                    let mut a = [0u8; 16];
                    a[0] = i as u8;
                    if i == 0 {
                        a[1] = frag_n as u8;
                        let n = rest.len().min(14);
                        a[2..2 + n].copy_from_slice(&rest[..n]);
                        rest = &rest[n..];
                    } else {
                        let n = rest.len().min(15);
                        a[1..1 + n].copy_from_slice(&rest[..n]);
                        rest = &rest[n..];
                    }
                    msg.answers.push(Resource {
                        name: qname.clone(),
                        rtype: TYPE_AAAA,
                        class: CLASS_INET,
                        ttl: 60,
                        rdata: RData::Aaaa(a),
                    });
                }
            }
            _ => {}
        }
        if self.edns0 > 0 {
            msg.additionals.push(Resource {
                name: Name::root(),
                rtype: TYPE_OPT,
                class: self.edns0,
                ttl: 0,
                rdata: RData::Opt,
            });
        }
        msg.pack_compressed()
    }

    /// 官方 `Resp.Decode`：从应答里取回数据（TXT 单记录 / 其它类型多片按序号拼）。
    pub fn decode(&self, msg: &Message) -> Vec<u8> {
        let qtype = self.msg.questions[0].qtype;
        if qtype == TYPE_TXT {
            if msg.answers.len() == 1
                && self.domain.is_domain(&msg.answers[0].name)
                && msg.answers[0].rtype == TYPE_TXT
            {
                if let RData::Txt(strings) = &msg.answers[0].rdata {
                    let mut out = Vec::new();
                    for s in strings {
                        out.extend_from_slice(s);
                    }
                    return out;
                }
            }
            return Vec::new();
        }
        let mut frags: Vec<Vec<u8>> = Vec::new();
        for rr in &msg.answers {
            if !self.domain.is_domain(&rr.name) || rr.rtype != qtype {
                continue;
            }
            match (&rr.rdata, qtype) {
                (RData::A(a), TYPE_A) => frags.push((*a).to_vec()),
                (RData::Cname(n), TYPE_CNAME) => {
                    let d = self.domain.decode(n);
                    if d.is_empty() {
                        continue;
                    }
                    frags.push(d);
                }
                (RData::Aaaa(a), TYPE_AAAA) => frags.push(a.to_vec()),
                _ => {}
            }
        }
        frags.sort_by_key(|f| f.first().copied().unwrap_or(0));
        if frags.is_empty() || frags[0].len() < 2 || frags[0][1] as usize > frags.len() {
            return Vec::new();
        }
        let mut out = frags[0][2..].to_vec();
        for i in 1..frags.len() {
            if frags[i][0] == frags[i - 1][0] {
                return Vec::new();
            }
            out.extend_from_slice(&frags[i][1..]);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdns::domain::Domain;

    fn dom() -> Arc<Domain> {
        Arc::new(Domain::new("a.example.com", 255, 63, vec![1, 5, 16, 28], 0).unwrap())
    }

    fn query(name: Name, qtype: u16, edns0: u16) -> Message {
        let mut msg = Message::default();
        msg.header.recursion_desired = true;
        msg.questions.push(super::super::dns::Question {
            name,
            qtype,
            qclass: CLASS_INET,
        });
        if edns0 > 0 {
            msg.additionals.push(Resource {
                name: Name::root(),
                rtype: TYPE_OPT,
                class: edns0,
                ttl: 0,
                rdata: RData::Opt,
            });
        }
        msg
    }

    #[test]
    fn txt_round_trip() {
        let d = dom();
        let q = query(d.encode(b"hello"), TYPE_TXT, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let mut body = Vec::new();
        body.extend_from_slice(&[0xC0, 5]);
        body.extend_from_slice(b"world");
        let wire = r.encode(&body);
        let parsed = Message::unpack(&wire).unwrap();
        assert!(parsed.header.response);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(r.decode(&parsed), body);
    }

    #[test]
    fn a_and_aaaa_fragment_assembly() {
        let d = dom();
        for qtype in [TYPE_A, TYPE_AAAA] {
            let q = query(d.encode(b"q"), qtype, 0);
            let r = Resp::new(&q, d.clone(), 0);
            let body: Vec<u8> = (0..300u16).map(|i| i as u8).collect();
            let wire = r.encode(&body);
            let parsed = Message::unpack(&wire).unwrap();
            // 分片按序号排序后应能还原（每条带 1 字节序号 + 首片带总数）
            let got = r.decode(&parsed);
            // 末片不足一条 rdata 时官方会留零填充，因此只比较前缀
            assert!(got.len() >= body.len(), "qtype {qtype} got {}", got.len());
            assert_eq!(&got[..body.len()], &body[..], "qtype {qtype}");
        }
    }

    #[test]
    fn cname_round_trip_with_small_cap() {
        let d = Arc::new(Domain::new("a.example.com", 100, 63, vec![5], 0).unwrap());
        let q = query(d.encode(b"z"), TYPE_CNAME, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let body: Vec<u8> = (0..200u16).map(|i| i as u8).collect();
        let wire = r.encode(&body);
        let parsed = Message::unpack(&wire).unwrap();
        let got = r.decode(&parsed);
        assert!(got.len() >= body.len());
        assert_eq!(&got[..body.len()], &body[..]);
    }

    #[test]
    fn edns0_appends_opt_and_shrinks_cap() {
        let d = dom();
        let q = query(d.encode(b"x"), TYPE_TXT, 1232);
        let r = Resp::new(&q, d.clone(), 1232);
        let wire = r.encode(b"abc");
        let parsed = Message::unpack(&wire).unwrap();
        assert_eq!(parsed.additionals.len(), 1);
        assert_eq!(parsed.additionals[0].rtype, TYPE_OPT);
        assert_eq!(parsed.additionals[0].class, 1232);
    }

    #[test]
    fn new_cap_response_unknown_and_edns_shrink() {
        let d = dom();
        // 响应报文 cap 恒为 0。
        let mut q = query(d.encode(b"x"), TYPE_A, 0);
        q.header.response = true;
        assert_eq!(Resp::new(&q, d.clone(), 0).cap, 0);
        // 未知查询类型 cap 为 0。
        let q = query(d.encode(b"x"), 999, 0);
        assert_eq!(Resp::new(&q, d.clone(), 0).cap, 0);
        // A 正常 cap>0；带 EDNS0 时额外占用 11 字节，cap 更小。
        // 选 35 字节载荷使 base32 标签落在除法边界附近，确保 n 跨档。
        let payload = vec![b'x'; 35];
        let q0 = query(d.encode(&payload), TYPE_A, 0);
        let c0 = Resp::new(&q0, d.clone(), 0).cap;
        let q1 = query(d.encode(&payload), TYPE_A, 1232);
        let c1 = Resp::new(&q1, d.clone(), 1232).cap;
        assert!(c0 > 0);
        assert!(c1 < c0);
    }

    #[test]
    fn encode_empty_data_and_unknown_qtype_produce_no_answers() {
        let d = dom();
        // A/CNAME/AAAA 空数据不产生 Answer。
        for qtype in [TYPE_A, TYPE_CNAME, TYPE_AAAA] {
            let q = query(d.encode(b"e"), qtype, 0);
            let r = Resp::new(&q, d.clone(), 0);
            let parsed = Message::unpack(&r.encode(b"")).unwrap();
            assert!(parsed.answers.is_empty(), "qtype {qtype} 空数据不应有应答");
        }
        // TXT 空数据仍产生一条空字符串 TXT 记录（官方形态）。
        let q = query(d.encode(b"e"), TYPE_TXT, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let parsed = Message::unpack(&r.encode(b"")).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        match &parsed.answers[0].rdata {
            RData::Txt(strings) => assert!(strings.is_empty()),
            other => panic!("应为 TXT，实际 {other:?}"),
        }
        // 未知 qtype：仍置响应头，但不产生 Answer。
        let q = query(d.encode(b"u"), 999, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let parsed = Message::unpack(&r.encode(b"abc")).unwrap();
        assert!(parsed.header.response);
        assert!(parsed.answers.is_empty());
    }

    #[test]
    fn encode_without_edns_has_no_additional() {
        let d = dom();
        let q = query(d.encode(b"x"), TYPE_TXT, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let parsed = Message::unpack(&r.encode(b"abc")).unwrap();
        assert!(parsed.additionals.is_empty());
    }

    #[test]
    fn txt_multiple_strings_are_concatenated_on_decode() {
        let d = dom();
        let q = query(d.encode(b"big"), TYPE_TXT, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let body: Vec<u8> = (0..300u16).map(|i| i as u8).collect();
        let parsed = Message::unpack(&r.encode(&body)).unwrap();
        match &parsed.answers[0].rdata {
            RData::Txt(strings) => assert_eq!(strings.len(), 2),
            other => panic!("应为 TXT，实际 {other:?}"),
        }
        assert_eq!(r.decode(&parsed), body);
    }

    #[test]
    fn decode_txt_rejects_wrong_count_type_and_name() {
        let d = dom();
        let q = query(d.encode(b"t"), TYPE_TXT, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let mut parsed = Message::unpack(&r.encode(b"hello")).unwrap();

        // 两条 Answer 不满足「恰好一条」。
        let extra = parsed.answers[0].clone();
        parsed.answers.push(extra);
        assert!(r.decode(&parsed).is_empty());

        // 重置后改 rtype。
        let mut parsed = Message::unpack(&r.encode(b"hello")).unwrap();
        parsed.answers[0].rtype = TYPE_A;
        assert!(r.decode(&parsed).is_empty());

        // 重置后改应答名（非本域名）。
        let mut parsed = Message::unpack(&r.encode(b"hello")).unwrap();
        parsed.answers[0].name = Name::new("other.com.").unwrap();
        assert!(r.decode(&parsed).is_empty());
    }

    #[test]
    fn decode_non_txt_fragment_validation_failures() {
        let d = dom();
        let q = query(d.encode(b"a"), TYPE_A, 0);
        let r = Resp::new(&q, d.clone(), 0);
        let qname = q.questions[0].name.clone();

        // 没有任何 Answer。
        let mut empty = Message::default();
        empty.questions.push(q.questions[0].clone());
        assert!(r.decode(&empty).is_empty());

        // 首片不足 2 字节（无总数）：A/AAAA 固定 4/16 字节，这里用变长 CNAME 构造。
        let qc = query(d.encode(b"c"), TYPE_CNAME, 0);
        let rc = Resp::new(&qc, d.clone(), 0);
        let mut mc = Message::default();
        mc.questions.push(qc.questions[0].clone());
        mc.answers.push(Resource {
            name: qc.questions[0].name.clone(),
            rtype: TYPE_CNAME,
            class: CLASS_INET,
            ttl: 60,
            rdata: RData::Cname(d.encode(&[0x00])),
        });
        assert!(rc.decode(&mc).is_empty());

        // 首片声明总数 5，但实际只有 1 片。
        let mut m = Message::default();
        m.questions.push(q.questions[0].clone());
        m.answers.push(Resource {
            name: qname.clone(),
            rtype: TYPE_A,
            class: CLASS_INET,
            ttl: 60,
            rdata: RData::A([0, 5, 1, 2]),
        });
        assert!(r.decode(&m).is_empty());

        // 两片序号重复。
        let mut m = Message::default();
        m.questions.push(q.questions[0].clone());
        for a in [[0u8, 1, 1, 0], [0u8, 2, 3, 0]] {
            m.answers.push(Resource {
                name: qname.clone(),
                rtype: TYPE_A,
                class: CLASS_INET,
                ttl: 60,
                rdata: RData::A(a),
            });
        }
        assert!(r.decode(&m).is_empty());

        // 类型不匹配的 Answer 被过滤。
        let mut m = Message::default();
        m.questions.push(q.questions[0].clone());
        m.answers.push(Resource {
            name: qname,
            rtype: TYPE_AAAA,
            class: CLASS_INET,
            ttl: 60,
            rdata: RData::Aaaa([0u8; 16]),
        });
        assert!(r.decode(&m).is_empty());
    }
}
