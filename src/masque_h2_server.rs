//! masque 入站：TLS(ALPN h2) + HTTP/2 扩展 CONNECT(`:protocol: connect-ip`)。
//!
//! 对照官方 `transport/internet/masque/{hub.go,http2_server.go}` +
//! `proxy/masque/{server.go,pool.go}` + `connectip/capsule.go`：
//! 认证走 `users` 里的 `email`/`pass`（Basic），地址从 `settings.address`
//! 前缀池里按序分配，随后下发 `ADDRESS_ASSIGN` 与 `ROUTE_ADVERTISEMENT`。
//!
//! 本模块只覆盖 h2 路径；h3（QUIC DATAGRAM）留待后续小步。

use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::masque::{
    self, AssignedAddress, IpPrefix, IpRoute, MasqueServerAddress, MasqueServerSettings,
    MasqueServerUser,
};

/// 地址池：每个配置前缀一个游标，顺序分配主机地址。
pub struct MasquePool {
    addrs: Vec<MasqueServerAddress>,
    cursors: Mutex<Vec<Vec<u8>>>,
}

impl MasquePool {
    pub fn new(addrs: &[MasqueServerAddress]) -> Self {
        let cursors = addrs.iter().map(|a| a.prefix.ip.clone()).collect();
        Self {
            addrs: addrs.to_vec(),
            cursors: Mutex::new(cursors),
        }
    }

    /// 隧道内的服务端 IPv6 地址（smoltcp 栈的本地地址）。
    pub fn server_ipv6(&self) -> Option<[u8; 16]> {
        self.addrs
            .iter()
            .find(|a| !a.prefix.is_v4() && a.server.len() == 16)
            .map(|a| {
                let mut v = [0u8; 16];
                v.copy_from_slice(&a.server);
                v
            })
    }

    /// 隧道内的服务端 IPv4 地址（smoltcp 栈的本地地址）。
    pub fn server_ipv4(&self) -> Option<[u8; 4]> {
        self.addrs
            .iter()
            .find(|a| a.prefix.is_v4() && a.server.len() == 4)
            .map(|a| [a.server[0], a.server[1], a.server[2], a.server[3]])
    }

    /// 分配一个与 `want_v4` 同族的可用主机地址；跳过网络地址与 server 自身地址。
    pub fn alloc(&self, want_v4: bool) -> Option<Vec<u8>> {
        let mut cursors = match self.cursors.lock() {
            Ok(c) => c,
            Err(p) => p.into_inner(),
        };
        for (i, a) in self.addrs.iter().enumerate() {
            if a.prefix.is_v4() != want_v4 {
                continue;
            }
            let mut cand = cursors[i].clone();
            // 前缀最多 2^n 个地址；这里按「逐个 next」推进，超出前缀就跳过该池。
            for _ in 0..(1u32 << 8) {
                cand = masque::next_addr(&cand);
                if !prefix_contains(&a.prefix, &cand) {
                    break;
                }
                if cand == a.server {
                    continue;
                }
                cursors[i] = cand.clone();
                return Some(cand);
            }
        }
        None
    }
}

/// 入站路径：接受 h2 连接上的每个 CONNECT-IP 流。
pub async fn serve<S>(
    stream: S,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // RFC 8441：协商扩展 CONNECT 必须在 SETTINGS 里声明 ENABLE_CONNECT_PROTOCOL，
    // 否则客户端带 `:protocol` 的 HEADERS 会被 h2 层直接判为协议错误。
    let mut conn = h2::server::Builder::new()
        .enable_connect_protocol()
        .handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque/h2: handshake: {e}")))?;
    while let Some(accepted) = conn.accept().await {
        let (req, respond) = match accepted {
            Ok(v) => v,
            Err(e) => {
                eprintln!("rxray: masque/h2 accept error: {e}");
                break;
            }
        };
        let settings = settings.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream(req, respond, settings, pool).await {
                eprintln!("rxray: masque/h2 stream: {e}");
            }
        });
    }
    Ok(())
}

async fn handle_stream(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
) -> io::Result<()> {
    // 扩展 CONNECT：h2 crate 把 `:protocol` 解到 extensions 里的 `Protocol`。
    let protocol = req
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    if protocol != "connect-ip" {
        let _ = respond.send_response(
            http::Response::builder().status(400).body(()).unwrap_or_else(|_| http::Response::new(())),
            true,
        );
        return Ok(());
    }

    // `capsule-protocol: ?1` 是 CONNECT-IP 的协商标记。
    let capsule_ok = req
        .headers()
        .get("capsule-protocol")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim() == "?1")
        .unwrap_or(false);
    if !capsule_ok {
        let _ = respond.send_response(
            http::Response::builder().status(400).body(()).unwrap_or_else(|_| http::Response::new(())),
            true,
        );
        return Ok(());
    }

    // 官方 `validateBasicAuth`：Authorization: Basic base64(user:pass)。
    if !check_basic_auth(req.headers(), &settings.users) {
        let _ = respond.send_response(
            http::Response::builder()
                .status(401)
                .header("www-authenticate", "Basic realm=\"masque\"")
                .body(())
                .unwrap_or_else(|_| http::Response::new(())),
            true,
        );
        return Ok(());
    }

    let mut send = match respond.send_response(
        http::Response::builder().status(200).body(()).unwrap_or_else(|_| http::Response::new(())),
        false,
    ) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    // 下行统一走 channel：多个转发的回包共用一个 SendStream。
    let (down_tx, mut down_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(cap) = down_rx.recv().await {
            if send.send_data(Bytes::from(cap), false).is_err() {
                return;
            }
        }
        let _ = send.send_data(Bytes::new(), true);
    });

    // TCP 走 smoltcp 用户态栈（AnyIP 透明代理）；回包同样经 down_tx 写回。
    let stack = pool.server_ipv4().map(|ip| {
        let (net_tx, mut net_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let down = down_tx.clone();
        tokio::spawn(async move {
            while let Some(pkt) = net_rx.recv().await {
                match masque::compose_datagram(&pkt) {
                    Ok(cap) => {
                        if down.send(cap).is_err() {
                            return;
                        }
                    }
                    Err(e) => eprintln!("rxray: masque tcp reply: {e}"),
                }
            }
        });
        let ip6 = pool.server_ipv6().map(|v| {
            smoltcp::wire::Ipv6Address::from(std::net::Ipv6Addr::from(v))
        });
        crate::masque_netstack::start(
            smoltcp::wire::Ipv4Address::from(std::net::Ipv4Addr::from(ip)),
            ip6,
            net_tx,
        )
    });

    let mut buf: Vec<u8> = Vec::new();
    let mut body = req.into_body();
    while let Some(chunk) = body.data().await {
        let data = match chunk {
            Ok(d) => d,
            Err(_) => break,
        };
        let _ = body.flow_control().release_capacity(data.len());
        buf.extend_from_slice(&data);

        // 一次 DATA 里可能有多条 capsule；半条留到下一个 DATA。
        loop {
            let Some((type_id, payload, used)) = crate::masque_h2::take_capsule(&buf) else {
                break;
            };
            buf.drain(..used);
            match type_id {
                masque::CAPSULE_ADDRESS_REQUEST => {
                    let assigned = assign_addresses(&payload, &pool);
                    let cap = masque::encode_address_assign(&assigned);
                    if down_tx.send(cap).is_err() {
                        return Ok(());
                    }
                    let cap = masque::encode_route_advertisement(&pool_routes(&pool));
                    if down_tx.send(cap).is_err() {
                        return Ok(());
                    }
                }
                // DATAGRAM：用户态数据面（9-6c-2）。目前只处理 IPv4 UDP。
                masque::CAPSULE_DATAGRAM => {
                    // DATAGRAM 载荷 = contextID(varint, 通常 1 字节 0x00) + IP 包。
                    let pkt = if payload.len() > 1
                        && (payload[1] >> 4 == 4 || payload[1] >> 4 == 6)
                    {
                        payload[1..].to_vec()
                    } else {
                        payload
                    };
                    // 协议分流：TCP(6) 交给 smoltcp 栈，其余走 UDP 直转（v4/v6 同判）。
                    if pkt.len() >= 20 && pkt[9] == 6 {
                        match stack.as_ref() {
                            Some(s) => s.push(pkt),
                            None => eprintln!("rxray: masque tcp: 未配置 IPv4 地址池，丢弃"),
                        }
                    } else {
                        let tx = down_tx.clone();
                        tokio::spawn(async move {
                            forward_ip_packet(&pkt, tx).await;
                        });
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// 一帧 DATAGRAM 里的 IP 包：UDP 走本机 socket 转发，回包封装成 DATAGRAM 写回。
async fn forward_ip_packet(packet: &[u8], down: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) {
    if packet.len() >= 40 && packet[0] >> 4 == 6 {
        if packet[6] == 17 {
            return forward_ipv6_udp(packet, down).await;
        }
        // 非 UDP：回 ICMPv6 目的不可达（code 4 端口不可达），避免客户端超时黑洞。
        if let Some(reply) = build_icmpv6_unreachable(packet) {
            if let Ok(cap) = masque::compose_datagram(&reply) {
                let _ = down.send(cap);
            }
        }
        return;
    }
    let Some(pkt) = parse_ipv4_udp(packet) else {
        if packet.len() >= 20 && packet[9] != 17 {
            if let Some(reply) = build_icmp_unreachable_v4(packet) {
                if let Ok(cap) = masque::compose_datagram(&reply) {
                    let _ = down.send(cap);
                }
            }
            return;
        }
        let head = &packet[..packet.len().min(12)];
        eprintln!("rxray: masque datagram: 暂只支持 IPv4/IPv6 UDP/TCP（{}B, head={:02x?}）", packet.len(), head);
        return;
    };
    let sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rxray: masque udp bind: {e}");
            return;
        }
    };
    let dst = format!("{}:{}", fmt_ip(&pkt.dst), pkt.dport);
    let _ = sock
        .send_to(&pkt.payload, &dst)
        .await
        .map_err(|e| eprintln!("rxray: masque udp send {dst}: {e}"));
    let mut rbuf = vec![0u8; 65535];
    let reply = match tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut rbuf)).await {
        Ok(Ok((n, _))) => build_ipv4_udp(&pkt.dst, &pkt.src, pkt.dport, pkt.sport, &rbuf[..n]),
        _ => return,
    };
    match masque::compose_datagram(&reply) {
        Ok(cap) => {
            let _ = down.send(cap);
        }
        Err(e) => eprintln!("rxray: masque reply datagram: {e}"),
    }
}

struct UdpPacket {
    src: Vec<u8>,
    dst: Vec<u8>,
    sport: u16,
    dport: u16,
    payload: Vec<u8>,
}

/// 解析 IPv4 + UDP；其它协议返回 None（TCP 合成留待后续）。
fn parse_ipv4_udp(packet: &[u8]) -> Option<UdpPacket> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let hdr_len = ((packet[0] & 0x0f) as usize) << 2;
    if hdr_len < 20 || packet.len() < hdr_len + 8 {
        return None;
    }
    if packet[9] != 17 {
        return None;
    }
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total > packet.len() || total < hdr_len + 8 {
        return None;
    }
    Some(UdpPacket {
        src: packet[12..16].to_vec(),
        dst: packet[16..20].to_vec(),
        sport: u16::from_be_bytes([packet[hdr_len], packet[hdr_len + 1]]),
        dport: u16::from_be_bytes([packet[hdr_len + 2], packet[hdr_len + 3]]),
        payload: packet[hdr_len + 8..total].to_vec(),
    })
}

fn fmt_ip(ip: &[u8]) -> String {
    ip.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".")
}

fn build_ipv4_udp(src: &[u8], dst: &[u8], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(src);
    pkt[16..20].copy_from_slice(dst);
    let hck = ipv4_hdr_checksum(&pkt);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + pkt.len() - 20);
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let ck = ipv4_hdr_checksum(&pseudo);
    let off = 20 + 6;
    pkt[off..off + 2].copy_from_slice(&if ck == 0 { 0xffffu16 } else { ck }.to_be_bytes());
    pkt
}

async fn forward_ipv6_udp(packet: &[u8], down: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) {
    let Some(pkt) = parse_ipv6_udp(packet) else {
        eprintln!("rxray: masque datagram: 暂只支持 IPv4/IPv6 UDP（v6 {}B）", packet.len());
        return;
    };
    let sock = match tokio::net::UdpSocket::bind("[::]:0").await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rxray: masque udp6 bind: {e}");
            return;
        }
    };
    let Ok(dst): Result<std::net::SocketAddr, _> =
        format!("[{}]:{}", fmt_ip6(&pkt.dst), pkt.dport).parse()
    else {
        eprintln!("rxray: masque v6 dst 解析失败: {:?}", pkt.dst);
        return;
    };
    let _ = sock.send_to(&pkt.payload, dst).await;
    let mut rbuf = vec![0u8; 65535];
    let reply = match tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut rbuf)).await {
        Ok(Ok((n, _))) => build_ipv6_udp(&pkt.dst, &pkt.src, pkt.dport, pkt.sport, &rbuf[..n]),
        _ => return,
    };
    if let Ok(cap) = masque::compose_datagram(&reply) {
        let _ = down.send(cap);
    }
}

fn parse_ipv6_udp(packet: &[u8]) -> Option<UdpPacket> {
    if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 17 {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if packet.len() < 40 + payload_len || payload_len < 8 {
        return None;
    }
    Some(UdpPacket {
        src: packet[8..24].to_vec(),
        dst: packet[24..40].to_vec(),
        sport: u16::from_be_bytes([packet[40], packet[41]]),
        dport: u16::from_be_bytes([packet[42], packet[43]]),
        payload: packet[48..40 + payload_len].to_vec(),
    })
}

fn fmt_ip6(ip: &[u8]) -> String {
    if ip.len() != 16 {
        return "::1".to_string();
    }
    let mut parts = Vec::new();
    for c in ip.chunks(2) {
        parts.push(format!("{:x}", u16::from_be_bytes([c[0], c[1]])));
    }
    parts.join(":")
}

fn build_ipv6_udp(src: &[u8], dst: &[u8], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let plen = 8 + payload.len();
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(src);
    pkt[24..40].copy_from_slice(dst);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&(plen as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    pseudo.extend_from_slice(&(plen as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&pkt[40..]);
    let ck = {
        let s = ipv4_hdr_checksum(&pseudo);
        if s == 0 { 0xffff } else { s }
    };
    let off = 40 + 6;
    pkt[off..off + 2].copy_from_slice(&ck.to_be_bytes());
    pkt
}

fn ipv4_hdr_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// `ADDRESS_REQUEST` 载荷 → `ADDRESS_ASSIGN` 条目：按请求里的族分配主机地址。
fn assign_addresses(payload: &[u8], pool: &MasquePool) -> Vec<AssignedAddress> {
    let reqs = match masque::parse_address_request(payload) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rxray: masque ADDRESS_REQUEST parse: {e}");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (request_id, wanted) in reqs {
        // 请求里是 `0.0.0.0/32` / `::/128` 这类裸族标记，按族分配。
        let want_v4 = wanted.is_v4();
        match pool.alloc(want_v4) {
            Some(ip) => {
                let bits = if want_v4 { 32 } else { 128 };
                if let Ok(prefix) = IpPrefix::new(ip, bits) {
                    out.push(AssignedAddress { request_id, prefix });
                }
            }
            None => eprintln!("rxray: masque pool exhausted for v4={want_v4}"),
        }
    }
    out
}

/// 下发的路由通告：每个池前缀一条，`ipProtocol` 0 表示全部协议。
fn pool_routes(pool: &MasquePool) -> Vec<IpRoute> {
    pool.addrs
        .iter()
        .map(|a| IpRoute {
            start: a.prefix.ip.clone(),
            end: prefix_last(&a.prefix),
            ip_protocol: 0,
        })
        .collect()
}

fn prefix_contains(prefix: &IpPrefix, ip: &[u8]) -> bool {
    if ip.len() != prefix.ip.len() {
        return false;
    }
    let masked = mask_prefix(&prefix.ip, prefix.bits);
    mask_prefix(ip, prefix.bits) == masked
}

fn prefix_last(prefix: &IpPrefix) -> Vec<u8> {
    let mut v = mask_prefix(&prefix.ip, prefix.bits);
    for (i, byte) in v.iter_mut().enumerate() {
        let bit_start = i * 8;
        for bit in 0..8usize {
            if bit_start + bit >= prefix.bits as usize {
                *byte |= 1 << (7 - bit);
            }
        }
    }
    v
}

fn mask_prefix(ip: &[u8], bits: u8) -> Vec<u8> {
    let mut out = vec![0u8; ip.len()];
    for (i, b) in ip.iter().enumerate() {
        let bit_start = i * 8;
        if (bit_start + 8) <= bits as usize {
            out[i] = *b;
        } else if bit_start >= bits as usize {
            out[i] = 0;
        } else {
            let keep = bits as usize - bit_start;
            let mask = 0xffu8 << (8 - keep);
            out[i] = b & mask;
        }
    }
    out
}

fn check_basic_auth(headers: &http::HeaderMap, users: &[MasqueServerUser]) -> bool {
    use base64::Engine;
    let Some(value) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(b64) = value.strip_prefix("Basic ").or_else(|| value.strip_prefix("basic ")) else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(raw) else {
        return false;
    };
    let Some((user, pass)) = text.split_once(':') else {
        return false;
    };
    users.iter().any(|u| u.email == user && u.pass == pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool_v4() -> MasquePool {
        MasquePool::new(&[MasqueServerAddress {
            prefix: IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
            server: vec![10, 0, 0, 1],
        }])
    }

    #[test]
    fn pool_skips_server_address_and_advances() {
        let p = pool_v4();
        let first = p.alloc(true).unwrap();
        assert_eq!(first, vec![10, 0, 0, 2], "首个可分配地址应跳过 .1（服务端自身）");
        let second = p.alloc(true).unwrap();
        assert_eq!(second, vec![10, 0, 0, 3]);
    }

    #[test]
    fn pool_stops_at_prefix_end() {
        let p = MasquePool::new(&[MasqueServerAddress {
            prefix: IpPrefix::new(vec![10, 0, 0, 0], 30).unwrap(),
            server: vec![10, 0, 0, 1],
        }]);
        assert_eq!(p.alloc(true).unwrap(), vec![10, 0, 0, 2]);
        assert_eq!(p.alloc(true).unwrap(), vec![10, 0, 0, 3]);
        assert!(p.alloc(true).is_none(), "前缀耗尽后不应越界分配");
    }

    #[test]
    fn route_covers_whole_prefix() {
        let p = pool_v4();
        let routes = pool_routes(&p);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].start, vec![10, 0, 0, 0]);
        assert_eq!(routes[0].end, vec![10, 0, 0, 255]);
        assert_eq!(routes[0].ip_protocol, 0);
    }

    #[test]
    fn address_request_assigns_v4_and_v6() {
        let pool = MasquePool::new(&[
            MasqueServerAddress {
                prefix: IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
                server: vec![10, 0, 0, 1],
            },
            MasqueServerAddress {
                prefix: IpPrefix::new(vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64)
                    .unwrap(),
                server: vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            },
        ]);
        let reqs = masque::default_address_requests();
        let payload: Vec<u8> = {
            // 直接复用编码器，再取 payload 段
            let cap = masque::encode_address_request(&reqs);
            cap[2..].to_vec()
        };
        let assigned = assign_addresses(&payload, &pool);
        assert_eq!(assigned.len(), 2);
        assert!(assigned[0].prefix.is_v4());
        assert!(!assigned[1].prefix.is_v4());
    }

    #[test]
    fn basic_auth_matches_user_and_pass() {
        let users = vec![MasqueServerUser {
            email: "u1".into(),
            pass: "p1".into(),
            level: 0,
        }];
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", "Basic dTE6cDE=".parse().unwrap());
        assert!(check_basic_auth(&headers, &users));
        headers.insert("authorization", "Basic dTE6cDI=".parse().unwrap());
        assert!(!check_basic_auth(&headers, &users));
        headers.remove("authorization");
        assert!(!check_basic_auth(&headers, &users));
    }
}

#[cfg(test)]
mod v6_tests {
    use super::*;

    #[test]
    fn build_and_parse_ipv6_udp_roundtrip() {
        let src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let body = b"rxray-v6";
        let pkt = build_ipv6_udp(&src, &dst, 5000, 4000, body);
        let back = parse_ipv6_udp(&pkt).expect("parse");
        assert_eq!(back.src, src);
        assert_eq!(back.dst, dst);
        assert_eq!((back.sport, back.dport), (5000, 4000));
        assert_eq!(back.payload, body);
    }
}

fn build_icmp_unreachable_v4(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 20 || orig[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((orig[0] & 0x0f) as usize) * 4;
    if ihl < 20 || orig.len() < ihl {
        return None;
    }
    let quoted = &orig[..orig.len().min(ihl + 8)];
    let mut icmp = vec![3u8, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(quoted);
    let ck = ipv4_hdr_checksum(&icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&orig[16..20]); // src = 原 dst
    pkt[16..20].copy_from_slice(&orig[12..16]); // dst = 原 src
    let hck = ipv4_hdr_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt.extend_from_slice(&icmp);
    Some(pkt)
}

fn build_icmpv6_unreachable(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 40 || orig[0] >> 4 != 6 {
        return None;
    }
    let quoted = &orig[..orig.len().min(48)];
    let mut icmp = vec![1u8, 4, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(quoted);
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    pkt[6] = 58; // ICMPv6
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&orig[24..40]);
    pkt[24..40].copy_from_slice(&orig[8..24]);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&icmp);
    let ck = ipv4_hdr_checksum(&pseudo);
    icmp[2..4].copy_from_slice(&(if ck == 0 { 0xffff } else { ck }).to_be_bytes());
    pkt.extend_from_slice(&icmp);
    Some(pkt)
}

#[cfg(test)]
mod icmp_tests {
    use super::*;

    #[test]
    fn v4_unreachable_mirrors_addresses() {
        let mut orig = vec![0u8; 20];
        orig[0] = 0x45;
        orig[9] = 1;
        orig[12..16].copy_from_slice(&[10, 0, 0, 2]);
        orig[16..20].copy_from_slice(&[10, 0, 0, 99]);
        orig.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        let pkt = build_icmp_unreachable_v4(&orig).expect("build");
        assert_eq!((pkt[12..16].to_vec(), pkt[16..20].to_vec()), (vec![10, 0, 0, 99], vec![10, 0, 0, 2]));
        assert_eq!((pkt[20], pkt[21]), (3, 3));
    }

    #[test]
    fn v6_unreachable_mirrors_addresses() {
        let mut orig = vec![0u8; 40];
        orig[0] = 0x60;
        orig[6] = 1;
        orig[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        orig[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        let pkt = build_icmpv6_unreachable(&orig).expect("build");
        assert_eq!(pkt[8..24], orig[24..40]);
        assert_eq!((pkt[40], pkt[41]), (1, 4));
    }
}
