//! 出站 `sendThrough` 的解析与源地址绑定（官方 `infra/conf/xray.go` 的 `ParseSendThough`
//! + `app/proxyman/outbound/handler.go` 的 `SetOutboundGateway` + `transport/internet/system_dialer.go`）。
//!
//! 官方把这个值挂到 `session.Outbound.Gateway`，随后系统拨号器把它当 `LocalAddr`：
//! - 纯 IP：直接作为本地地址；
//! - `IP/前缀`：在子网内随机取一个地址（`ParseRandomIP`，含网络地址与广播地址）；
//! - `origin` / `srcip`：分别取入站的本地地址、客户端源地址（本模块只做解析，运行期由调用方处理）。

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendThrough {
    /// 固定 IP，或 `IP/前缀` 形式（`prefix` 非空时在子网内随机取地址）。
    Ip { ip: IpAddr, prefix: Option<u8> },
    /// 官方 `origin`：用入站的本地地址。
    Origin,
    /// 官方 `srcip`：用入站连接的客户端源地址。
    SrcIp,
}

/// 官方 `ParseSendThough`：带 `/` 的一律按 CIDR 拆（前缀非法时不报错，交给后续使用）；
/// 否则按 `net.ParseAddress` 处理，只认 IP 字面量与 `origin` / `srcip`。
pub fn parse(raw: &str) -> Option<SendThrough> {
    if let Some((ip, prefix)) = raw.split_once('/') {
        let ip: IpAddr = ip.trim().parse().ok()?;
        let prefix: u8 = prefix.trim().parse().ok()?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        if u32::from(prefix) > bits {
            return None;
        }
        return Some(SendThrough::Ip {
            ip,
            prefix: Some(prefix),
        });
    }
    match raw {
        "origin" => return Some(SendThrough::Origin),
        "srcip" => return Some(SendThrough::SrcIp),
        _ => {}
    }
    let ip: IpAddr = raw.parse().ok()?;
    Some(SendThrough::Ip { ip, prefix: None })
}

impl SendThrough {
    /// 官方 `SetOutboundGateway` 的 `Gateway`：`origin` / `srcip` 需要入站上下文，
    /// 这里返回 `None`，由调用方按需补充。
    pub fn resolve(self) -> Option<IpAddr> {
        match self {
            SendThrough::Ip { ip, prefix: None } => Some(ip),
            SendThrough::Ip {
                ip,
                prefix: Some(p),
            } => Some(random_in_cidr(ip, p)),
            SendThrough::Origin | SendThrough::SrcIp => None,
        }
    }
}

/// 官方 `ParseRandomIP`：在 `base/prefix` 里随机取一个地址。
/// 官方是 `network + rand(0..2^(bits-ones))`，等价于「掩码外的位全部随机」。
pub fn random_in_cidr(base: IpAddr, prefix: u8) -> IpAddr {
    use rand::Rng as _;
    let mut rng = rand::thread_rng();
    match base {
        IpAddr::V4(v4) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            let net = u32::from(v4) & mask;
            let rnd: u32 = rng.gen();
            IpAddr::V4(std::net::Ipv4Addr::from(net | (rnd & !mask)))
        }
        IpAddr::V6(v6) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            let net = u128::from(v6) & mask;
            let rnd: u128 = rng.gen();
            IpAddr::V6(std::net::Ipv6Addr::from(net | (rnd & !mask)))
        }
    }
}

/// 按目标地址族选 wildcard 源地址（官方 UDP 分支在 `src == nil` 时就是这么选的）。
/// 按出站 `sendThrough` 的语义挑源地址：`origin` 用这条入站连接的本地地址，
/// `srcip` 用客户端源地址，固定地址直接用自己的。官方在 `outbound.Handler` 的
/// `pickIP` / `SetOriginAddr` 里做同样的事，取不到时退回不绑源地址。
pub fn pick_via(
    mode: Option<&SendThrough>,
    local: Option<IpAddr>,
    source: Option<IpAddr>,
) -> Option<IpAddr> {
    match mode {
        Some(SendThrough::Origin) => local,
        Some(SendThrough::SrcIp) => source,
        Some(other) => other.resolve(),
        None => None,
    }
}

pub fn wildcard_for(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    }
}

/// TCP 拨号并按 `sendThrough` 绑源地址。
///
/// `via` 是 `sendThrough` 的源地址；进程级的出站网卡（tun 的 `autoOutboundsInterface`）
/// 也要在这次拨号上生效 —— 否则系统路由把流量灌进 tun 之后，出站 socket 又按路由绕回 tun，
/// 形成自环。有全局网卡时统一走 `sockopt::dial_tcp_opts`（它内部 `apply_mark_and_dev`
/// 会读全局网卡并把 `via` bind 上），没有时保持原来的系统解析 + `connect`。
pub async fn tcp_connect(to: &str, via: Option<IpAddr>) -> std::io::Result<tokio::net::TcpStream> {
    if crate::sockopt::global_outbound_interface().is_some() {
        if let Some((host, port)) = to.rsplit_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                return crate::sockopt::dial_tcp_opts(host, port, &Default::default(), via).await;
            }
        }
    }
    let Some(via) = via else {
        return tokio::net::TcpStream::connect(to).await;
    };
    let remote = resolve_first(to).await?;
    let sock = match remote {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    sock.bind(SocketAddr::new(via, 0))?;
    sock.connect(remote).await
}

/// 带超时的 TCP 拨号（`sendThrough` 版本），用于直连路径的 10s 限时。
pub async fn tcp_connect_timeout(
    to: &str,
    via: Option<IpAddr>,
    timeout: Duration,
) -> std::io::Result<tokio::net::TcpStream> {
    match tokio::time::timeout(timeout, tcp_connect(to, via)).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("direct: {to} timed out"),
        )),
    }
}

/// 官方各出站 `client` 的 `retry.ExponentialBackoff(5, 100)`：共 5 次尝试，
/// 每次失败后 sleep 0/100/200/300/400ms（最后一次失败后同样 sleep，累计约 1s）。
/// 失败时把「相邻文本不同」的错误聚合成官方 `common/retry: [..] > common/retry: all retry attempts failed`。
pub async fn retry_connect<F, Fut>(attempt_fn: F) -> std::io::Result<tokio::net::TcpStream>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<tokio::net::TcpStream>>,
{
    retry(attempt_fn).await
}

/// Go `net.OpError` 文本：`dial tcp <addr>: connect: <原因>`（官方错误链的尾巴）。
pub fn go_dial_err(dest: &str, e: &std::io::Error) -> String {
    let op = match e.raw_os_error() {
        Some(111) => "connect: connection refused",
        Some(113) => "connect: no route to host",
        Some(110) => "connect: connection timed out",
        Some(101) => "connect: network is unreachable",
        _ => {
            // 域名解析失败：Go 的 `net.DNSError` 走 `OpError{Op:"dial", Net:..., Err:DNS}`，
            // 文本形如 `dial tcp: lookup <host> on <ns>:53: no such host`（注意 `dial tcp` 后
            // 没有 ` <addr>`，因为 DNS 错误没有远端地址）。这里按系统 resolver 拼同样文本。
            if is_lookup_failure(e) {
                return format!(
                    "dial tcp: lookup {} on {}:53: no such host",
                    host_of(dest),
                    system_nameserver()
                );
            }
            return format!("dial tcp {dest}: {e}");
        }
    };
    format!("dial tcp {dest}: {op}")
}

/// `std::io::Error` 里「名字解析不出来」的形态（`getaddrinfo` 失败没有 errno）。
fn is_lookup_failure(e: &std::io::Error) -> bool {
    if e.raw_os_error().is_some() {
        return false;
    }
    let t = e.to_string();
    t.contains("failed to lookup address information") || t.contains("Name or service not known")
}

/// `host:port` / `[v6]:port` / `host` 里的 host 部分。
fn host_of(dest: &str) -> String {
    if let Some(rest) = dest.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once(']') {
            return h.to_string();
        }
    }
    match dest.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => dest.to_string(),
    }
}

/// 系统 resolver 的第一个 nameserver（Go 的纯 Go resolver 读 `/etc/resolv.conf` 同一个值）。
fn system_nameserver() -> String {
    let txt = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    for line in txt.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Some(ns) = rest.split_whitespace().next() {
                return ns.to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

/// 官方出站拨号错误的完整内层文本：`transport/internet/tcp: failed to dial to dest > dial tcp ...`
/// （`transport/internet/tcp/dialer.go` 的包装，出站层见 `proxy/*/client.go`）。
pub fn go_dial_err_wrapped(dest: &str, e: &std::io::Error) -> String {
    format!(
        "transport/internet/tcp: failed to dial to dest > {}",
        go_dial_err(dest, e)
    )
}

/// 官方 `retry.ExponentialBackoff(5, 100)` 的通用版：最多 5 次，失败后 sleep
/// 0/100/200/300/400ms（最后一次失败后也 sleep），相邻相同错误只保留一条。
/// 失败文本与 `common/retry` 一致：`common/retry: [<e1> <e2>] > common/retry: all retry attempts failed`（官方
/// `errors.New(accumulatedError)` 走 `fmt.Sprint([]error)`，元素之间只有一个空格）。
pub async fn retry<T, F, Fut>(attempt_fn: F) -> std::io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    retry_with(5, 100, attempt_fn).await
}

/// 同上，但可指定尝试次数与退避步长：官方 vless/vmess 出站用 `ExponentialBackoff(5, 200)`，
/// 其余出站用 `(5, 100)`（批次 390）。
pub async fn retry_with<T, F, Fut>(
    attempts: usize,
    delay_ms: u64,
    mut attempt_fn: F,
) -> std::io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let mut errs: Vec<String> = Vec::new();
    let mut last: Option<std::io::Error> = None;
    for attempt in 0..attempts as u64 {
        match attempt_fn().await {
            Ok(s) => return Ok(s),
            Err(e) => {
                let text = e.to_string();
                if errs.last() != Some(&text) {
                    errs.push(text);
                }
                last = Some(e);
                tokio::time::sleep(Duration::from_millis(delay_ms * attempt)).await;
            }
        }
    }
    // 官方 retry 的返回错误是 `common/retry: [..] > all retry attempts failed` 这条新错误，
    // `errors.Cause` 不再是底层 io.EOF，所以 `handler.go` 那条「EOF 静默」不会再命中。
    // 这里也统一用 Other，避免把底层 kind 传上去让上层误判成静默。
    let _ = last.as_ref().map(|e| e.kind());
    Err(std::io::Error::other(format!(
        "common/retry: [{}] > common/retry: all retry attempts failed",
        errs.join(" ")
    )))
}

async fn resolve_first(to: &str) -> std::io::Result<SocketAddr> {
    let mut addrs = tokio::net::lookup_host(to).await?;
    addrs.next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, format!("no address for {to}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_cidr_and_special_domains() {
        assert_eq!(
            parse("10.0.0.1"),
            Some(SendThrough::Ip {
                ip: "10.0.0.1".parse().unwrap(),
                prefix: None
            })
        );
        assert_eq!(
            parse("::1"),
            Some(SendThrough::Ip {
                ip: "::1".parse().unwrap(),
                prefix: None
            })
        );
        assert_eq!(parse("origin"), Some(SendThrough::Origin));
        assert_eq!(parse("srcip"), Some(SendThrough::SrcIp));
        assert_eq!(parse("example.com"), None);
        assert_eq!(parse("10.0.0.0/33"), None);
        assert_eq!(
            parse("10.0.0.0/24"),
            Some(SendThrough::Ip {
                ip: "10.0.0.0".parse().unwrap(),
                prefix: Some(24)
            })
        );
    }

    #[test]
    fn cidr_random_stays_inside_subnet() {
        for _ in 0..200 {
            let ip = random_in_cidr("192.168.5.0".parse().unwrap(), 24);
            let s = ip.to_string();
            assert!(s.starts_with("192.168.5."), "{s}");
        }
        let base: IpAddr = "2001:db8::".parse().unwrap();
        let mask = u128::MAX << (128 - 32);
        for _ in 0..200 {
            let ip = random_in_cidr(base, 32);
            let value = match ip {
                IpAddr::V6(v6) => u128::from(v6),
                other => panic!("not v6: {other}"),
            };
            let base_value = match base {
                IpAddr::V6(v6) => u128::from(v6),
                _ => unreachable!(),
            };
            assert_eq!(value & mask, base_value & mask, "{ip}");
        }
        assert_eq!(
            random_in_cidr("10.1.2.3".parse().unwrap(), 32),
            "10.1.2.3".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            random_in_cidr("::1".parse().unwrap(), 128),
            "::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn pick_via_semantics() {
        let local: IpAddr = "169.254.125.226".parse().unwrap();
        let source: IpAddr = "9.106.176.246".parse().unwrap();
        let fixed: SendThrough = parse("192.168.1.7").unwrap();
        assert_eq!(
            pick_via(Some(&SendThrough::Origin), Some(local), Some(source)),
            Some(local)
        );
        assert_eq!(
            pick_via(Some(&SendThrough::SrcIp), Some(local), Some(source)),
            Some(source)
        );
        assert_eq!(
            pick_via(Some(&fixed), Some(local), Some(source)),
            Some("192.168.1.7".parse().unwrap())
        );
        assert_eq!(pick_via(None, Some(local), Some(source)), None);
        // 入站拿不到地址（QUIC 入站）时 `origin` 退化为不绑，与官方取不到 OriginAddr 一致。
        assert_eq!(
            pick_via(Some(&SendThrough::Origin), None, Some(source)),
            None
        );
        assert_eq!(pick_via(Some(&SendThrough::SrcIp), Some(local), None), None);
    }

    #[test]
    fn wildcard_matches_family() {
        assert!(wildcard_for("1.2.3.4:80".parse().unwrap()).is_ipv4());
        assert!(wildcard_for("[::1]:80".parse().unwrap()).is_ipv6());
    }

    #[tokio::test]
    async fn batch390_retry_with_custom_delay() {
        // 官方 vless/vmess 出站的步长是 200ms：`ExponentialBackoff(5, 200)`。
        let mut n = 0;
        let t0 = std::time::Instant::now();
        let r: std::io::Result<()> = retry_with(3, 50, || {
            n += 1;
            async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "x",
                ))
            }
        })
        .await;
        assert!(r.is_err());
        assert_eq!(n, 3);
        // 0 + 50 + 100。
        assert!(t0.elapsed() >= std::time::Duration::from_millis(90));
        assert_eq!(
            r.unwrap_err().to_string(),
            "common/retry: [x] > common/retry: all retry attempts failed"
        );
    }

    #[test]
    fn batch390_go_dial_err_wrapped_text() {
        // 官方出站拨号错误链的内层文本（`transport/internet/tcp` + Go net.OpError）。
        let cases = [
            (111, "connect: connection refused"),
            (113, "connect: no route to host"),
            (110, "connect: connection timed out"),
            (101, "connect: network is unreachable"),
        ];
        for (errno, want) in cases {
            let e = std::io::Error::from_raw_os_error(errno);
            assert_eq!(
                go_dial_err_wrapped("127.0.0.1:1", &e),
                format!(
                    "transport/internet/tcp: failed to dial to dest > dial tcp 127.0.0.1:1: {want}"
                )
            );
        }
        // 没有 errno 的错误保留原文（如 DNS 失败）。
        let e = std::io::Error::new(std::io::ErrorKind::NotFound, "no address for x");
        assert_eq!(
            go_dial_err_wrapped("x:1", &e),
            "transport/internet/tcp: failed to dial to dest > dial tcp x:1: no address for x"
        );
    }

    #[tokio::test]
    async fn batch389_retry_connect_backoff_and_error_text() {
        // 前两次失败、第三次成功：官方 5 次上限内成功即返回。
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = l.accept().await;
        });
        let mut tries = 0;
        let t0 = std::time::Instant::now();
        let conn = retry_connect(|| {
            tries += 1;
            let attempt = tries;
            async move {
                if attempt < 3 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "nope",
                    ))
                } else {
                    tokio::net::TcpStream::connect(addr).await
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(tries, 3);
        // 0ms + 100ms 两段退避。
        assert!(t0.elapsed() >= std::time::Duration::from_millis(90));
        drop(conn);

        // 全失败：5 次尝试、聚合文本与官方一致（相邻相同错误只留一条）。
        let mut n = 0;
        let t1 = std::time::Instant::now();
        let err = retry_connect(|| {
            n += 1;
            async move {
                Err::<tokio::net::TcpStream, _>(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "dial tcp 127.0.0.1:1: connect: connection refused",
                ))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(n, 5);
        assert_eq!(
            err.to_string(),
            "common/retry: [dial tcp 127.0.0.1:1: connect: connection refused] > common/retry: all retry attempts failed"
        );
        // 0+100+200+300+400。
        assert!(t1.elapsed() >= std::time::Duration::from_millis(950));
    }

    #[tokio::test]
    async fn tcp_connect_binds_source_address() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = l.accept().await;
        });
        let c = tcp_connect(&addr.to_string(), Some("127.0.0.1".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(c.local_addr().unwrap().ip().to_string(), "127.0.0.1");
        // 目标族与源地址族不一致时 bind 会失败，与 Go `net.Dialer` 的 LocalAddr 行为一致。
        assert!(tcp_connect(&addr.to_string(), Some("::1".parse().unwrap()))
            .await
            .is_err());
    }
}

#[test]
fn go_dial_err_dns_lookup_shape() {
    // 与官方 Go resolver 的 `dial tcp: lookup <host> on <ns>:53: no such host` 同形
    let e = std::io::Error::new(
        std::io::ErrorKind::Other,
        "failed to lookup address information: Name or service not known",
    );
    let t = go_dial_err("no-such-host.invalid:80", &e);
    assert!(
        t.starts_with("dial tcp: lookup no-such-host.invalid on "),
        "{t}"
    );
    assert!(t.ends_with(":53: no such host"), "{t}");
    // 有 errno 的连接错误仍走原来的 connect: 映射
    let e = std::io::Error::from_raw_os_error(111);
    assert_eq!(
        go_dial_err("127.0.0.1:9", &e),
        "dial tcp 127.0.0.1:9: connect: connection refused"
    );
}
