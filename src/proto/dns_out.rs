//! `dns` outbound — 对齐官方 `proxy/dns`（`Handler.Process`）。
//!
//! 路由把 DNS 流量（典型是 `{"network":"udp","port":53,"outboundTag":"dns-out"}`）
//! 交给本出站后：
//! - 目标取自 `settings.address/port`，缺省用请求自身的目标；
//! - `A`/`AAAA` 查询**不上游**，直接用 `dns.servers` 解析并本地作答
//!   （官方 `parseIPQuery` + `handleIPQuery`）；
//! - 其它查询类型按 `nonIPQuery` 处理：`reject`（默认）回 REFUSED、`drop` 直接丢、
//!   `skip` 原样转给上游 DNS；
//! - `blockTypes` 命中的类型按官方语义终止该会话（`reject` 时先回 REFUSED）。
//!
//! 空闲超时按官方 `proxy/dns` 的 `Init`：
//! `policyManager.ForLevel(config.UserLevel).Timeouts.ConnectionIdle`，
//! 即取 `policy.levels[<userLevel>].connIdle`（没配该 level 就是官方默认 300s）。
//! 额外接受 `settings.timeout`（秒，rxray 扩展键，官方忽略未知键）作为显式覆盖。

use crate::dns::Resolver;
use crate::route::DomainPattern;
use crate::util::lockok::LockOk;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// `nonIPQuery`：官方只接受 `reject` | `drop` | `skip`，缺省 `""` 等价 `reject`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NonIpQuery {
    Reject,
    Drop,
    Skip,
}

impl NonIpQuery {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "" | "reject" => Some(Self::Reject),
            "drop" => Some(Self::Drop),
            "skip" => Some(Self::Skip),
            _ => None,
        }
    }
}

/// 官方 `proxy/dns.RuleAction`（`rules[].action`）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuleAction {
    Direct,
    Drop,
    Return,
    Hijack,
}

/// 一条 `rules[]`：qType 为空表示匹配所有类型，domain 为空表示匹配所有域名。
#[derive(Clone, Debug)]
pub struct DnsRule {
    pub action: RuleAction,
    pub qtypes: Vec<u16>,
    /// 官方按 `geodata.ParseDomainRules(..., Domain_Substr)` 解析：无前缀即子串匹配。
    pub domains: Vec<DomainPattern>,
    pub rcode: u16,
}

impl DnsRule {
    fn apply(&self, qtype: u16, host: &str) -> bool {
        if !self.qtypes.is_empty() && !self.qtypes.contains(&qtype) {
            return false;
        }
        if self.domains.is_empty() {
            return true;
        }
        self.domains.iter().any(|d| d.matches(host))
    }
}

#[derive(Clone, Debug)]
pub struct DnsOutbound {
    /// `settings.address`：覆盖请求的目标地址（可带端口）。
    pub server: Option<String>,
    /// `settings.port`：覆盖端口。
    pub port: Option<u16>,
    /// `settings.network`：覆盖上游网络（`tcp` / `udp`），缺省跟随来源。
    pub network: Option<String>,
    pub non_ip_query: NonIpQuery,
    pub block_types: Vec<u16>,
    /// `rules[]`（含 legacy 字段展开出的等价规则），按顺序匹配（批次 336）。
    pub rules: Vec<DnsRule>,
    pub timeout: Duration,
    pub resolver: Arc<Resolver>,
}

/// 上游目的地：已解析成 `ip:port`，`tcp` 表示用 TCP 承载上游 DNS。
#[derive(Clone, Debug)]
pub struct Route {
    pub addr: String,
    pub tcp: bool,
}

/// 一条查询处理完之后的动作。
pub enum Verdict {
    /// 本地作答，会话继续。
    Reply(Vec<u8>),
    /// 本地作答后结束会话（官方 blockTypes 命中后 `return nil`）。
    ReplyStop(Vec<u8>),
    /// 丢弃，会话继续。
    Drop,
    /// 命中 blockTypes 且 `nonIPQuery` 不是 `reject`：静默结束会话。
    Stop,
    /// 原样转给上游 DNS，把上游应答回给客户端。
    Forward,
}

struct Query {
    id: u16,
    name: String,
    qtype: u16,
    /// 去掉 12 字节头部后的 question 段（类型 + 类已包含）。
    question: Vec<u8>,
}

/// 解析一个查询报文；非查询（QR=1）或畸形包返回 `None`。
fn parse_query(msg: &[u8]) -> Option<Query> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    if qd == 0 {
        return None;
    }
    let (name, mut off) = decode_name(msg, 12)?;
    if off + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
    off += 4;
    Some(Query {
        id: u16::from_be_bytes([msg[0], msg[1]]),
        name,
        qtype,
        question: msg[12..off].to_vec(),
    })
}

/// 解压域名（支持 `0xC0` 指针），返回（带尾点的名字，下一个字段的偏移）。
fn decode_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut end = off;
    let mut hops = 0usize;
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            off += 1;
            if !jumped {
                end = off;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *msg.get(off + 1)? as usize;
            if !jumped {
                end = off + 2;
            }
            jumped = true;
            hops += 1;
            if hops > 8 {
                return None;
            }
            off = ptr;
            continue;
        }
        let label_end = off + 1 + len;
        labels.push(String::from_utf8_lossy(msg.get(off + 1..label_end)?).to_string());
        off = label_end;
        if !jumped {
            end = off;
        }
    }
    let name = if labels.is_empty() {
        "".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Some((name, end))
}

/// 组应答：QR/AA/RD/RA 置位（与官方 `dnsmessage.NewBuilder` 的头部一致），
/// question 段原样回抄，答案用 `0xC00C` 指回问题名。
fn build_response(q: &Query, rcode: u16, answers: &[(IpAddr, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + answers.len() * 28);
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&(0x8000u16 | 0x0400 | 0x0100 | 0x0080 | (rcode & 0x000f)).to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&q.question);
    for (ip, ttl) in answers {
        out.extend_from_slice(&[0xc0, 0x0c]);
        let (rtype, rdata): (u16, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (1, v4.octets().to_vec()),
            IpAddr::V6(v6) => (28, v6.octets().to_vec()),
        };
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

const RCODE_REFUSED: u16 = 5;
const LOCAL_TTL: u32 = 60;

impl DnsOutbound {
    /// 官方 `Handler.Init` + `Process` 里确定 `dest` 的那一段。
    pub async fn route(&self, host: &str, port: u16, src_tcp: bool) -> io::Result<Route> {
        // 官方 `Process`：`dest.Network` 来自 `ob.Target`（客户端请求的目标），
        // 也就是上游网络跟随来源；`rewriteServer.network` 才会覆盖。
        let tcp = match self.network.as_deref() {
            Some("tcp") => true,
            Some("udp") => false,
            None => src_tcp,
            Some(other) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("dns outbound: unknown network {other}"),
                ))
            }
        };
        let (h, p) = match self.server.as_deref() {
            Some(s) => {
                let (h, sp) = split_host_port(s);
                (h, self.port.or(sp).unwrap_or(53))
            }
            None => (host.to_string(), self.port.unwrap_or(port)),
        };
        let target = format!("{h}:{p}");
        let mut addrs = tokio::net::lookup_host(&target)
            .await
            .map_err(|e| io::Error::other(format!("dns outbound: {target}: {e}")))?;
        let addr = addrs
            .next()
            .ok_or_else(|| io::Error::other(format!("dns outbound: {target} has no address")))?;
        Ok(Route {
            addr: addr.to_string(),
            tcp,
        })
    }

    /// 单条报文的判定（官方 `request()` 分支的等价实现）。
    pub async fn process(&self, raw: &[u8]) -> Verdict {
        let Some(q) = parse_query(raw) else {
            return Verdict::Drop;
        };
        let host = q.name.to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        // 官方 `applyRules`：命中第一条规则；否则 A/AAAA 走本地解析，其余按 NOERROR 空答。
        let (action, rcode) = self
            .rules
            .iter()
            .find(|r| r.apply(q.qtype, host))
            .map(|r| (r.action, r.rcode))
            .unwrap_or(if matches!(q.qtype, 1 | 28) {
                (RuleAction::Hijack, 0)
            } else {
                (RuleAction::Return, 0)
            });
        match action {
            RuleAction::Drop => {
                eprintln!(
                    "rxray: dns outbound blocked type {} for {}",
                    q.qtype, q.name
                );
                Verdict::Drop
            }
            RuleAction::Return => Verdict::Reply(build_response(&q, rcode, &[])),
            RuleAction::Direct => Verdict::Forward,
            RuleAction::Hijack => {
                if !matches!(q.qtype, 1 | 28) {
                    eprintln!("rxray: dns outbound can only hijack A/AAAA records");
                    return Verdict::Reply(build_response(&q, rcode, &[]));
                }
                // 官方 `handleIPQuery`：拿到地址→NOERROR 带记录；NOERROR 空→NOERROR 空答；
                // 上游非零 rCode→原样带回；完全问不到→静默不回（这里退化成 Drop）。
                match self.resolver.lookup_full(&q.name, q.qtype).await {
                    crate::dns::Lookup::Ips(ips, ttl) => {
                        // 官方把 `LookupIP` 回来的 TTL 原样写进应答（hosts 固定 10，
                        // 上游记录用它自己的 TTL）。
                        let answers: Vec<(IpAddr, u32)> =
                            ips.into_iter().map(|ip| (ip, ttl.max(1))).collect();
                        Verdict::Reply(build_response(&q, 0, &answers))
                    }
                    crate::dns::Lookup::Empty => Verdict::Reply(build_response(&q, 0, &[])),
                    crate::dns::Lookup::Rcode(rc) => Verdict::Reply(build_response(&q, rc, &[])),
                    crate::dns::Lookup::Fail => {
                        // 官方 `proxy/dns` 的 `handleIPQuery` 失败链：
                        // `proxy/dns: ip query > app/dns: returning nil for domain X > app/dns: record not found`。
                        crate::log_line(
                            crate::LogLevel::Info,
                            &format!(
                                "proxy/dns: ip query > app/dns: returning nil for domain {} > app/dns: record not found",
                                q.name.trim_end_matches('.')
                            ),
                        );
                        Verdict::Drop
                    }
                }
            }
        }
    }
}

/// `1.1.1.1` / `1.1.1.1:53` / `[::1]:53` / `::1` 统一拆成（主机，可选端口）。
fn split_host_port(s: &str) -> (String, Option<u16>) {
    if let Some(rest) = s.strip_prefix('[') {
        return match rest.rsplit_once("]:") {
            Some((h, p)) => (h.to_string(), p.parse().ok()),
            None => (rest.trim_end_matches(']').to_string(), None),
        };
    }
    match s.rsplit_once(':') {
        // 裸 IPv6（多于一个冒号）没有端口。
        Some((h, _)) if h.contains(':') => (s.to_string(), None),
        Some((h, p)) => (h.to_string(), p.parse().ok()),
        None => (s.to_string(), None),
    }
}

async fn read_framed<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;
    let mut len = [0u8; 2];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u16::from_be_bytes(len) as usize;
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

async fn write_framed<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, msg: &[u8]) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    if msg.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dns message too large",
        ));
    }
    w.write_all(&(msg.len() as u16).to_be_bytes()).await?;
    w.write_all(msg).await
}

/// 上游连接。官方 `proxy/dns` 的 `Process` 只 dial 一次 `conn`，之后
/// `request()` 循环在一问一答里复用它（UDP 是同一个 socket，TCP 是同一条流），
/// 直到会话结束才关。
enum Upstream {
    Tcp(tokio::net::TcpStream),
    Udp(tokio::net::UdpSocket),
}

impl Upstream {
    async fn connect(route: &Route) -> io::Result<Self> {
        if route.tcp {
            Ok(Self::Tcp(
                tokio::net::TcpStream::connect(&route.addr).await?,
            ))
        } else {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            s.connect(&route.addr).await?;
            Ok(Self::Udp(s))
        }
    }

    async fn exchange(&mut self, msg: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Tcp(s) => {
                write_framed(s, msg).await?;
                match read_framed(s).await? {
                    Some(r) => Ok(r),
                    None => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "dns upstream closed",
                    )),
                }
            }
            Self::Udp(s) => {
                s.send(msg).await?;
                let mut buf = vec![0u8; 4096];
                let n = tokio::time::timeout(Duration::from_secs(5), s.recv(&mut buf))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "dns upstream timed out")
                    })??;
                Ok(buf[..n].to_vec())
            }
        }
    }
}

/// TCP 来源（DNS over TCP，2 字节长度前缀）。串行一问一答（官方是并发
/// request/response 两条任务，语义差别只在流水线化，测试无法观测）。
pub async fn serve_tcp<S>(
    out: DnsOutbound,
    client: &mut S,
    route: Route,
    own_link: bool,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 官方 `Process` 只 dial 一次上游，整个会话复用这条连接。
    let mut upstream: Option<Upstream> = None;
    loop {
        let Some(msg) = read_framed(client).await? else {
            return Ok(());
        };
        // 官方 `h.isOwnLink(ctx)`：这条连接就来自某个 dns client 自己，原样转发防自环。
        let verdict = if own_link {
            Verdict::Forward
        } else {
            out.process(&msg).await
        };
        match verdict {
            Verdict::Reply(r) => write_framed(client, &r).await?,
            Verdict::ReplyStop(r) => {
                write_framed(client, &r).await?;
                return Ok(());
            }
            Verdict::Drop => continue,
            Verdict::Stop => return Ok(()),
            Verdict::Forward => {
                if upstream.is_none() {
                    upstream = match Upstream::connect(&route).await {
                        Ok(u) => Some(u),
                        Err(e) => {
                            eprintln!("rxray: dns outbound upstream: {e}");
                            None
                        }
                    };
                }
                let resp = match upstream.as_mut() {
                    Some(u) => u.exchange(&msg).await,
                    None => Err(io::Error::other("dns upstream unavailable")),
                };
                match resp {
                    Ok(resp) => write_framed(client, &resp).await?,
                    Err(e) => {
                        eprintln!("rxray: dns outbound upstream: {e}");
                        // 上游坏了就丢掉，下一条报文重新 dial（官方此时是结束会话）。
                        upstream = None;
                    }
                }
            }
        }
    }
}

/// UDP 来源（每条数据报一条报文）。应答通过 `relay` 回给客户端，
/// `dst` 是客户端请求的目标（SOCKS5 UDP 头里要原样带回）。
pub async fn serve_udp(
    out: DnsOutbound,
    route: Route,
    relay: Arc<tokio::net::UdpSocket>,
    client_peer: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
    dst: String,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    own_link: bool,
) {
    let reply = |payload: Vec<u8>| {
        let relay = Arc::clone(&relay);
        let peer = Arc::clone(&client_peer);
        let dst = dst.clone();
        async move {
            let Some(p) = *peer.lock_ok() else {
                return;
            };
            let (host, port) = match dst.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(53)),
                None => (dst.clone(), 53),
            };
            let mut framed = crate::socks::udp_header(&host, port);
            framed.extend_from_slice(&payload);
            let _ = relay.send_to(&framed, p).await;
        }
    };
    let mut upstream: Option<Upstream> = None;
    loop {
        let idle = tokio::time::sleep(out.timeout);
        tokio::select! {
            maybe = rx.recv() => {
                let Some(msg) = maybe else { return };
                let verdict = if own_link { Verdict::Forward } else { out.process(&msg).await };
                match verdict {
                    Verdict::Reply(r) => reply(r).await,
                    Verdict::ReplyStop(r) => { reply(r).await; return; }
                    Verdict::Drop => {}
                    Verdict::Stop => return,
                    Verdict::Forward => {
                        // 与 TCP 来源一致：整条会话复用一条上游连接。
                        if upstream.is_none() {
                            upstream = Upstream::connect(&route).await.ok();
                        }
                        let resp = match upstream.as_mut() {
                            Some(u) => u.exchange(&msg).await,
                            None => Err(io::Error::other("dns upstream unavailable")),
                        };
                        match resp {
                            Ok(resp) => reply(resp).await,
                            Err(e) => {
                                eprintln!("rxray: dns outbound upstream: {e}");
                                upstream = None;
                            }
                        }
                    }
                }
            }
            _ = idle => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out
    }

    #[test]
    fn parses_question_and_type() {
        let q = parse_query(&query("example.com", 1)).unwrap();
        assert_eq!(q.name, "example.com.");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.id, 0x1234);
    }

    #[test]
    fn refused_response_echoes_question() {
        let raw = query("example.com", 16);
        let q = parse_query(&raw).unwrap();
        let r = build_response(&q, RCODE_REFUSED, &[]);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80, "QR bit");
        assert_eq!(r[3] & 0x0f, RCODE_REFUSED as u8);
        assert_eq!(&r[6..8], &[0, 0], "no answers");
        assert!(r[12..].starts_with(b"\x07example"));
    }

    #[test]
    fn a_record_answer_layout() {
        let raw = query("example.com", 1);
        let q = parse_query(&raw).unwrap();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let r = build_response(&q, 0, &[(ip, 30)]);
        assert_eq!(&r[6..8], &[0, 1]);
        let qend = 12 + q.question.len();
        assert_eq!(&r[qend..qend + 2], &[0xc0, 0x0c], "name pointer");
        assert_eq!(&r[qend + 2..qend + 6], &[0, 1, 0, 1], "A/IN");
        assert_eq!(&r[qend + 10..qend + 12], &[0, 4], "rdlen");
        assert_eq!(&r[qend + 12..qend + 16], &[127, 0, 0, 1]);
    }

    #[test]
    fn aaaa_record_answer_layout() {
        let raw = query("example.com", 28);
        let q = parse_query(&raw).unwrap();
        let ip: IpAddr = "::1".parse().unwrap();
        let r = build_response(&q, 0, &[(ip, 30)]);
        let qend = 12 + q.question.len();
        assert_eq!(&r[qend + 2..qend + 6], &[0, 28, 0, 1], "AAAA/IN");
        assert_eq!(&r[qend + 10..qend + 12], &[0, 16]);
    }

    #[test]
    fn response_packets_are_not_queries() {
        let mut raw = query("example.com", 1);
        raw[2] |= 0x80;
        assert!(parse_query(&raw).is_none());
    }

    fn rule(action: RuleAction, qtypes: Vec<u16>, domains: Vec<&str>, rcode: u16) -> DnsRule {
        DnsRule {
            action,
            qtypes,
            domains: domains
                .into_iter()
                .map(crate::route::DomainPattern::parse_dns)
                .collect(),
            rcode,
        }
    }

    #[test]
    fn rule_without_filters_matches_everything() {
        // 官方 `DNSOutboundRuleConfig.Apply`：qTypes / domains 为空都当“任意”。
        let r = rule(RuleAction::Drop, vec![], vec![], 0);
        assert!(r.apply(1, "example.com"));
        assert!(r.apply(16, "whatever.test"));
    }

    #[test]
    fn rule_qtype_filter() {
        let r = rule(RuleAction::Return, vec![28], vec![], 3);
        assert!(r.apply(28, "a.test"));
        assert!(!r.apply(1, "a.test"));
        assert!(!r.apply(16, "a.test"));
    }

    #[test]
    fn rule_domain_is_substring_by_default() {
        // 官方走 `geodata.ParseDomainRules(..., Domain_Substr)`：无前缀就是子串匹配。
        let r = rule(RuleAction::Direct, vec![], vec!["ample.co"], 0);
        assert!(r.apply(1, "example.com"));
        assert!(!r.apply(1, "example.org"));
        let exact = rule(RuleAction::Direct, vec![], vec!["full:example.com"], 0);
        assert!(exact.apply(1, "example.com"));
        assert!(!exact.apply(1, "www.example.com"));
    }

    #[test]
    fn rule_port_style_domain_still_matches() {
        // 带 `:` 的写法按“域名 + 端口”处理，端口不限时等同于纯域名。
        let r = rule(RuleAction::Direct, vec![], vec!["domain:example.com"], 0);
        assert!(r.apply(1, "example.com"));
        assert!(!r.apply(1, "example.org"));
    }

    #[test]
    fn split_host_port_variants() {
        assert_eq!(split_host_port("1.1.1.1"), ("1.1.1.1".to_string(), None));
        assert_eq!(
            split_host_port("1.1.1.1:5353"),
            ("1.1.1.1".to_string(), Some(5353))
        );
        assert_eq!(split_host_port("::1"), ("::1".to_string(), None));
        assert_eq!(split_host_port("[::1]:53"), ("::1".to_string(), Some(53)));
    }

    #[test]
    fn decode_name_plain_labels_and_trailing_offset() {
        // 普通多标签：3www 7example 3com 0，返回带尾点名字，off 指向终止 0 字节之后。
        let msg = [
            3u8, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
            b'm', 0,
        ];
        let (name, off) = decode_name(&msg, 0).expect("普通名字应解码");
        assert_eq!(name, "www.example.com.");
        assert_eq!(off, msg.len());

        // 空名（仅根标签 0）。
        let (name, off) = decode_name(&[0u8], 0).expect("根标签应解码为空名");
        assert_eq!(name, "");
        assert_eq!(off, 1);

        // 从非 0 偏移开始解码，end 相对整个报文。
        let msg = [0xAA, 0xBB, 3, b'a', b'b', b'c', 0];
        let (name, off) = decode_name(&msg, 2).expect("偏移解码");
        assert_eq!(name, "abc.");
        assert_eq!(off, 7);
    }

    #[test]
    fn decode_name_compression_pointer() {
        // 偏移 0 放指针 0xC00C 指向偏移 12；偏移 2..12 为占位（指针直接跳转不读）。
        let mut msg = vec![0xC0, 0x0C];
        msg.extend(std::iter::repeat_n(0xAAu8, 10));
        assert_eq!(msg.len(), 12);
        msg.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0,
        ]);
        let (name, off) = decode_name(&msg, 0).expect("压缩指针应解码");
        assert_eq!(name, "www.example.com.");
        // 首次跳转时 end 记为指针两字节之后（off=2），不跟随到目标末尾。
        assert_eq!(off, 2);

        // 指针指向后续标签：偏移 0 指针 0xC002，偏移 2 起为 3a 0。
        let msg = [0xC0, 0x02, 3, b'a', b'b', b'c', 0];
        let (name, off) = decode_name(&msg, 0).expect("前向指针应解码");
        assert_eq!(name, "abc.");
        assert_eq!(off, 2);
    }

    #[test]
    fn decode_name_rejects_bad_pointer_and_loop() {
        // 指针越界（0xC0FF 指向 255，报文仅 4 字节）。
        assert!(decode_name(&[0xC0, 0xFF, 0, 0], 0).is_none());
        // 指针截断（只有首字节 0xC0，缺第二字节）。
        assert!(decode_name(&[0xC0], 0).is_none());
        // 标签长度越界（声明 10 字节但报文不足）。
        assert!(decode_name(&[10, b'a', b'b'], 0).is_none());
        // 循环指针：偏移 0 指向偏移 0，hops 超过 8 后拒绝。
        let msg = [0xC0, 0x00];
        assert!(decode_name(&msg, 0).is_none());
    }

    #[test]
    fn non_ip_query_parse_branches() {
        assert_eq!(NonIpQuery::parse(""), Some(NonIpQuery::Reject));
        assert_eq!(NonIpQuery::parse("reject"), Some(NonIpQuery::Reject));
        assert_eq!(NonIpQuery::parse("drop"), Some(NonIpQuery::Drop));
        assert_eq!(NonIpQuery::parse("skip"), Some(NonIpQuery::Skip));
        assert_eq!(NonIpQuery::parse("REJECT"), None);
        assert_eq!(NonIpQuery::parse("unknown"), None);
    }
}
