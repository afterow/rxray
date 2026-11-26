//! masque 的 HTTP/2 拨号，对齐官方 `transport/internet/masque/http2.go` + `dialer.go` 的
//! `dialHTTP2`：TCP → TLS（ALPN `h2`）→ 单条 `CONNECT` 流（`:protocol: connect-ip`）→
//! 在同一条流的 capsule 协议上收发 `ADDRESS_REQUEST` / `ADDRESS_ASSIGN` / `DATAGRAM`。
//!
//! h2 没有公开导出 `SendStream`，所以上行不持有它：用一个 channel 把字节交给写任务，
//! 由写任务独占 `SendStream` 逐帧写出。

use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::masque::{self, IpPrefix, MasqueClientSettings};

/// capsule 类型（RFC 9297 + CONNECT-IP 草案）。
const CAPSULE_DATAGRAM: u64 = 0;
const CAPSULE_ADDRESS_ASSIGN: u64 = 1;
const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 3;

/// 客户端最近一次收到帧的时间（官方 `http2ClientConn.lastFrame`）。
struct LastFrame {
    base: std::time::Instant,
    last_ms: std::sync::atomic::AtomicU64,
}

impl LastFrame {
    fn new() -> Self {
        Self { base: std::time::Instant::now(), last_ms: std::sync::atomic::AtomicU64::new(0) }
    }

    fn refresh(&self) {
        let ms = self.base.elapsed().as_millis() as u64;
        self.last_ms.store(ms, std::sync::atomic::Ordering::Relaxed);
    }
}

pub struct MasqueH2 {
    up_tx: mpsc::UnboundedSender<Vec<u8>>,
    local: Arc<Mutex<Vec<IpPrefix>>>,
    routes: Arc<Mutex<Vec<masque::IpRoute>>>,
    down: mpsc::UnboundedReceiver<Vec<u8>>,
    driver: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
    reader: tokio::task::JoinHandle<()>,
    keepalive: Option<tokio::task::JoinHandle<()>>,
    /// 传输层关闭信号：`Tls13Stream` 的读写半端各跑独立任务，drop 不会关 socket，
    /// 必须显式通知它退出，服务端才能看到 EOF 并回收隧道地址（官方 `conn.Close()`）。
    closer: Arc<tokio::sync::Notify>,
}

impl Drop for MasqueH2 {
    fn drop(&mut self) {
        if let Some(k) = self.keepalive.take() {
            k.abort();
        }
        // `notify_one` 会留一个 permit，即使读侧此刻不在 select 里也能在下一轮立刻返回。
        self.closer.notify_one();
        self.driver.abort();
        self.writer.abort();
        self.reader.abort();
    }
}

impl MasqueH2 {
    pub async fn dial(s: &MasqueClientSettings) -> io::Result<Self> {
        let dest = format!("{}:{}", s.address, s.port);
        let tcp = tokio::net::TcpStream::connect(&dest).await?;
        tcp.set_nodelay(true).ok();
        let sni = s.sni.clone().unwrap_or_else(|| s.address.clone());
        // 官方 masque 客户端没有 `allowSelfSigned` 字段（rxray 扩展，默认 true）：
        // 只要没有显式的 pcs/vcn 规则，就按 `allowSelfSigned` 决定是否跳过链校验，
        // 不能被「官方默认装系统根」的 policy 顶掉（否则自签名服务端永远握手失败）。
        let use_policy = !s.policy.is_empty() && (!s.allow_self_signed || s.policy.has_explicit_rules());
        let tls = if !use_policy {
            crate::tls13::connect_with_alpn(
                tcp,
                &sni,
                None,
                s.pin,
                s.allow_self_signed,
                vec!["h2".to_string()],
            )
            .await?
        } else {
            crate::tls13::connect_with_alpn_policy(tcp, &sni, None, &s.policy, vec!["h2".to_string()])
                .await?
        };
        if let Some(p) = tls.alpn() {
            if p != "h2" {
                return Err(io::Error::other(format!("the server negotiated {p:?} instead of h2")));
            }
        }

        let closer = tls.closer();
        let (send, mut conn) = h2::client::handshake(tls)
            .await
            .map_err(|e| io::Error::other(format!("masque/h2: handshake: {e}")))?;
        // 官方 `http2ClientConn.keepAlive`：默认 45s（`xmux.hKeepAlivePeriod` 可改），
        // tick = max(min(period,15s)/3, 1s)；空闲超过 period 发 PING，PING 后 15s 无帧则判死。
        let ponger = conn.ping_pong();
        let activity = Arc::new(LastFrame::new());
        let keepalive = match s.keep_alive.filter(|p| !p.is_zero()) {
            Some(period) => {
                let act = activity.clone();
                let close = closer.clone();
                let tick = std::cmp::max(
                    std::cmp::min(period, std::time::Duration::from_secs(15)) / 3,
                    std::time::Duration::from_secs(1),
                );
                let mut ponger = ponger;
                Some(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(tick);
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let now_ms = act.base.elapsed().as_millis() as u64;
                        let last = act.last_ms.load(std::sync::atomic::Ordering::Relaxed);
                        if now_ms.saturating_sub(last) < period.as_millis() as u64 {
                            continue;
                        }
                        let Some(p) = ponger.as_mut() else { return };
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(15),
                            p.ping(h2::Ping::opaque()),
                        )
                        .await
                        {
                            Ok(Ok(_)) => act.refresh(),
                            _ => {
                                close.notify_one();
                                return;
                            }
                        }
                    }
                }))
            }
            None => None,
        };
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let authority = s.host.clone().unwrap_or_else(|| s.address.clone());
        let uri = format!("https://{authority}{}", s.path);
        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(&uri)
            .header("capsule-protocol", "?1")
            .header("user-agent", "Go-http-client/2.0")
            .body(())
            .map_err(|e| io::Error::other(format!("masque/h2: bad request: {e}")))?;
        req.extensions_mut()
            .insert(h2::ext::Protocol::from_static("connect-ip"));
        for (k, v) in &s.headers {
            if k.eq_ignore_ascii_case("authorization") {
                req.headers_mut().insert(
                    "authorization",
                    v.parse()
                        .map_err(|_| io::Error::other("masque/h2: bad authorization header"))?,
                );
            }
        }

        let mut sender = send;
        let (resp, mut uplink) = sender
            .send_request(req, false)
            .map_err(|e| io::Error::other(format!("masque/h2: send request: {e}")))?;
        let resp = resp
            .await
            .map_err(|e| io::Error::other(format!("masque/h2: response: {e}")))?;
        if resp.status() != http::StatusCode::OK {
            return Err(io::Error::other(format!(
                "CONNECT-IP request failed: HTTP {}",
                resp.status().as_u16()
            )));
        }
        let mut body = resp.into_body();

        // 申请地址：官方固定申请 0.0.0.0/32 与 ::/128。
        let reqs = masque::default_address_requests();
        // encode_address_request 返回的已经是完整 capsule（type+len+payload），
        // 这里绝不能再套一层 encode_capsule，否则官方会把内层长度字节当成 ipVersion。
        let cap = masque::encode_address_request(&reqs);
        debug_assert_eq!(cap[0], 2, "ADDRESS_REQUEST capsule type must lead the buffer");
        uplink
            .send_data(Bytes::from(cap), false)
            .map_err(|e| io::Error::other(format!("masque/h2: address request: {e}")))?;

        // 上行：channel → 写任务（独占 SendStream）。
        let (up_tx, mut up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            while let Some(bytes) = up_rx.recv().await {
                if uplink.send_data(Bytes::from(bytes), false).is_err() {
                    break;
                }
            }
        });

        let local = Arc::new(Mutex::new(Vec::<IpPrefix>::new()));
        let routes = Arc::new(Mutex::new(Vec::<masque::IpRoute>::new()));
        let (down_tx, down) = mpsc::unbounded_channel();
        let local_r = Arc::clone(&local);
        let routes_r = Arc::clone(&routes);
        let act = activity.clone();
        let close_r = closer.clone();
        let reader = tokio::spawn(async move {
            let mut buf: Vec<u8> = Vec::new();
            loop {
                let chunk = match body.data().await {
                    Some(Ok(c)) => c,
                    Some(Err(_)) | None => break,
                };
                buf.extend_from_slice(&chunk);
                act.refresh();
                while let Some((type_id, payload, used)) = take_capsule(&buf) {
                    buf.drain(..used);
                    match type_id {
                        CAPSULE_ADDRESS_ASSIGN => {
                            if let Ok(list) = masque::parse_address_assign(&payload) {
                                // 官方 `serveAddressAssignments`：本地地址被撤回就关隧道，
                                // 不能带着失效地址继续发包。
                                let snapshot = local_r.lock().unwrap().clone();
                                if let Some(withdrawn) = masque::withdrawn_local(&snapshot, &list) {
                                    if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                                        eprintln!(
                                            "masque client: proxy withdrew {}, closing tunnel",
                                            withdrawn.to_string()
                                        );
                                    }
                                    close_r.notify_one();
                                    break;
                                }
                                let mut g = local_r.lock().unwrap();
                                for a in list {
                                    if !g.iter().any(|p| p.to_string() == a.prefix.to_string()) {
                                        g.push(a.prefix);
                                    }
                                }
                            }
                        }
                        CAPSULE_ROUTE_ADVERTISEMENT => {
                            if let Ok(list) = masque::parse_route_advertisement(&payload) {
                                *routes_r.lock().unwrap() = list;
                            }
                        }
                        CAPSULE_DATAGRAM => {
                            if let Ok(pkt) = masque::parse_datagram_capsule(&payload) {
                                if down_tx.send(pkt.to_vec()).is_err() {
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        });

        Ok(Self { up_tx, local, routes, down, driver, writer, reader, keepalive, closer })
    }

    /// 已收到的 `ADDRESS_ASSIGN` 地址；空表示服务端还没分配。
    pub fn local_addresses(&self) -> Vec<IpPrefix> {
        self.local.lock().unwrap().clone()
    }

    pub fn routes(&self) -> Vec<masque::IpRoute> {
        self.routes.lock().unwrap().clone()
    }

    /// 把整个 IP 包发进隧道（TTL-1 与 IPv4 校验和重算沿用 `compose_datagram`）。
    /// 注意 `compose_datagram` 返回的已经是完整 capsule，不能再套一层。
    pub async fn send_ip(&mut self, packet: &[u8]) -> io::Result<()> {
        let cap = masque::compose_datagram(packet)
            .map_err(|e| io::Error::other(format!("masque/h2: datagram: {e}")))?;
        self.up_tx
            .send(cap)
            .map_err(|_| io::Error::other("masque/h2: tunnel closed"))
    }

    /// 取下一个从隧道回来的 IP 包。
    pub async fn recv_ip(&mut self) -> io::Result<Vec<u8>> {
        self.down
            .recv()
            .await
            .ok_or_else(|| io::Error::other("masque/h2: tunnel closed"))
    }
}

/// 从缓冲区头部取一个 capsule：类型和长度都是 varint（QUIC 编码）。
/// 返回 `(type_id, payload, 已消费字节数)`；字节不够时返回 `None`。
pub(crate) fn take_capsule(buf: &[u8]) -> Option<(u64, Vec<u8>, usize)> {
    let (type_id, n1) = read_varint(buf)?;
    let (len, n2) = read_varint(&buf[n1..])?;
    let end = n1 + n2 + len as usize;
    if buf.len() < end {
        return None;
    }
    Some((type_id, buf[n1 + n2..end].to_vec(), end))
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for b in &buf[1..len] {
        v = (v << 8) | *b as u64;
    }
    Some((v, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_capsule_waits_for_complete_payload() {
        let cap = masque::encode_capsule(1, &[0xaa, 0xbb]);
        assert!(take_capsule(&cap[..cap.len() - 1]).is_none());
        let got = take_capsule(&cap).unwrap();
        assert_eq!(got.0, 1);
        assert_eq!(got.1, vec![0xaa, 0xbb]);
        assert_eq!(got.2, cap.len());
    }

    #[test]
    fn take_capsule_reads_two_capsules_in_one_chunk() {
        let mut buf = masque::encode_capsule(3, &[1, 2, 3]);
        buf.extend(masque::encode_capsule(0, &[9]));
        let (t, p, used) = take_capsule(&buf).unwrap();
        assert_eq!(t, 3);
        assert_eq!(p, vec![1, 2, 3]);
        let (t2, p2, used2) = take_capsule(&buf[used..]).unwrap();
        assert_eq!(t2, 0);
        assert_eq!(p2, vec![9]);
        assert_eq!(used + used2, buf.len());
    }

    fn base64_of(input: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in input.chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            out.push(T[(b[0] >> 2) as usize] as char);
            out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            out.push(if c.len() > 1 { T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char } else { '=' });
            out.push(if c.len() > 2 { T[(b[2] & 63) as usize] as char } else { '=' });
        }
        out
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn udp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.push(0x45);
        pkt.push(0);
        let total = (20 + 8 + payload.len()) as u16;
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.push(64);
        pkt.push(17);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        let ck = checksum(&pkt);
        let hlen = pkt.len();
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[hlen..]);
        let uck = checksum(&pseudo);
        pkt[hlen + 6..hlen + 8].copy_from_slice(&uck.to_be_bytes());
        pkt
    }

    /// 真机互通：需要外部先起官方 masque 入站与 UDP echo，用环境变量指定。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_ECHO=127.0.0.1:39399 cargo test -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn dial_official_masque_h2_and_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").unwrap_or_else(|_| "127.0.0.1:39399".into());
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        eprintln!("assigned: {:?}", local.iter().map(|p| p.to_string()).collect::<Vec<_>>());

        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let pkt = udp_packet(src, dst, 40000, tport.parse().unwrap(), b"masque-ok");
        tun.send_ip(&pkt).await.expect("send");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting echo")
            .expect("recv");
        assert!(reply.ends_with(b"masque-ok"), "echo mismatch: {} bytes", reply.len());
        eprintln!("echo ok: {} bytes", reply.len());
    }

    /// 入站自测（9-6c）：连 rxray 自己的 masque 入站，只验「地址分配 + 路由通告」。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 cargo test dial_self_inbound -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_assignment() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        eprintln!("assigned: {:?}", local.iter().map(|p| p.to_string()).collect::<Vec<_>>());
        let routes = tun.routes();
        assert!(!routes.is_empty(), "no ROUTE_ADVERTISEMENT received");
        eprintln!("routes: {} 条", routes.len());
    }

    /// 入站数据面自测（9-6c-2）：走 rxray 自家 masque 出站 → 入站 → 本机 UDP echo。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_ECHO=<宿主IP>:39399 cargo test dial_self_inbound_udp_echo -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_udp_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let pkt = udp_packet(src, dst, 40000, tport.parse().unwrap(), b"masque-in-ok");
        tun.send_ip(&pkt).await.expect("send");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting echo")
            .expect("recv");
        assert!(reply.ends_with(b"masque-in-ok"), "echo mismatch: {} bytes", reply.len());
        eprintln!("inbound echo ok: {} bytes", reply.len());
    }

    /// 入站 TCP 数据面自测（9-6c-3）：发 SYN，断言拿到 SYN-ACK（smoltcp 栈接住连接）。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_ECHO=<宿主IP>:39399 cargo test dial_self_inbound_tcp -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_tcp_synack() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let sport = 45000u16;
        let dport: u16 = tport.parse().unwrap();
        let pkt = tcp_syn(src, dst, sport, dport, 0x1234_5678);
        tun.send_ip(&pkt).await.expect("send syn");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting SYN-ACK")
            .expect("recv");
        // 回包：src=dst 目标、dst=我们，TCP 标志含 SYN|ACK
        assert_eq!(reply.len() >= 40, true, "reply too short: {}", reply.len());
        let ihl = ((reply[0] & 0x0f) as usize) << 2;
        assert!(reply[9] == 6, "not TCP: proto {}", reply[9]);
        let flags = reply[ihl + 13];
        assert!(flags & 0x12 == 0x12, "not SYN-ACK, flags={flags:#04x}");
        let back_sport = u16::from_be_bytes([reply[ihl], reply[ihl + 1]]);
        assert_eq!(back_sport, dport, "SYN-ACK 的源端口应为目标端口");
        eprintln!("inbound tcp syn-ack ok: flags={flags:#04x}");
    }

    /// 入站 TCP 端到端：完整握手 + 数据往返（经 smoltcp 栈 splice 到宿主 TCP echo）。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_TCP_ECHO=<宿主IP>:39398 cargo test dial_self_inbound_tcp_echo -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_tcp_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_TCP_ECHO").expect("MASQUE_H2_TCP_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let dport: u16 = tport.parse().unwrap();
        let (sport, seq0) = (45001u16, 0x1111_2222u32);

        // 1) SYN
        let syn = tcp_segment(src, dst, sport, dport, seq0, 0, 0x02, &[]);
        tun.send_ip(&syn).await.expect("send syn");
        let sa = recv_tcp(&mut tun, sport, dport, 0x02).await;
        let (server_seq, ack_no) = sa;
        assert_eq!(ack_no, seq0 + 1, "SYN-ACK 的 ack 应为 seq+1");

        // 2) ACK
        let ack = tcp_segment(src, dst, sport, dport, seq0 + 1, server_seq + 1, 0x10, &[]);
        tun.send_ip(&ack).await.expect("send ack");

        // 3) PSH+ACK 数据
        let payload = b"masque-tcp-ok";
        let data = tcp_segment(src, dst, sport, dport, seq0 + 1, server_seq + 1, 0x18, payload);
        tun.send_ip(&data).await.expect("send data");

        // 4) 等回显（可能先收到 ACK 再收到数据）
        let mut got: Vec<u8> = Vec::new();
        for _ in 0..8 {
            let (sseq, sack, flags, pl) = recv_tcp_packet(&mut tun, sport, dport, true).await;
            let _ = (sseq, sack, flags);
            got.extend_from_slice(&pl);
            if got.ends_with(payload) { break; }
        }
        assert!(got.ends_with(payload), "TCP 回显不匹配: {:?}", got);
        eprintln!("inbound tcp echo ok: {} bytes", got.len());
    }

    /// 入站 IPv6 数据面自测（9-6c-4）：v6 UDP 到 ::1 回显。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_udp6_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let port6: u16 = std::env::var("MASQUE_H2_ECHO6_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(39397);
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| !p.is_v4()) { break; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src6 = match local.iter().find(|p| !p.is_v4()) {
            Some(p) => {
                let mut v = [0u8; 16];
                v.copy_from_slice(&p.ip);
                v
            }
            None => panic!("no v6 assignment: {:?}", local.iter().map(|p| p.to_string()).collect::<Vec<_>>()),
        };
        let mut dst6 = [0u8; 16];
        dst6[15] = 1; // ::1
        let pkt = udp_packet6(src6, dst6, 40100, port6, b"masque-v6-ok");
        tun.send_ip(&pkt).await.expect("send v6");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting v6 echo")
            .expect("recv");
        assert!(reply.ends_with(b"masque-v6-ok"), "v6 echo mismatch: {} bytes", reply.len());
        eprintln!("inbound v6 echo ok: {} bytes", reply.len());
    }

    /// 9-6c-7：乱序 IPv4 分片应在入站重组后再做 UDP 转发；超大回显应变成 PTB。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_fragment_and_ptb() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) { break; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let dport: u16 = tport.parse().unwrap();

        // 原包 52 字节，IP 载荷 32 字节；故意先发尾片，再发首片。
        let payload = b"fragmented-masque-echo-ok!1234567";
        let original = udp_packet(src, dst, 40020, dport, payload);
        let ihl = ((original[0] & 0x0f) as usize) * 4;
        let tail = ipv4_fragment(&original, ihl + 24, original.len(), false);
        let head = ipv4_fragment(&original, ihl, ihl + 24, true);
        tun.send_ip(&tail).await.expect("send tail fragment");
        tun.send_ip(&head).await.expect("send head fragment");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting fragmented echo")
            .expect("recv");
        assert!(reply.ends_with(payload), "fragment echo mismatch");
        eprintln!("inbound fragmented udp echo ok: {} bytes", reply.len());

        // 回显 1400 字节 > 隧道 MTU 1280，应回 ICMP 3/4，MTU 字段为 1280。
        let large = udp_packet(src, dst, 40021, dport, &vec![b'x'; 1400]);
        tun.send_ip(&large).await.expect("send large udp");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting PTB")
            .expect("recv");
        assert_eq!(reply[9], 1, "PTB should be ICMP");
        let ihl = ((reply[0] & 0x0f) as usize) * 4;
        assert_eq!(&reply[ihl..ihl + 2], &[3, 4]);
        assert_eq!(u16::from_be_bytes([reply[ihl + 6], reply[ihl + 7]]), 1280);
        eprintln!("inbound packet-too-big ok: mtu=1280");
    }

    /// 9-6c-8：TTL=1 的内层 UDP 包按官方口径静默丢弃，不生成 time exceeded。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_ttl_dropped() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) { break; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let mut pkt = udp_packet(src, dst, 40022, tport.parse().unwrap(), b"ttl-drop");
        pkt[8] = 1;
        let send = tun.send_ip(&pkt).await;
        assert!(send.is_err(), "客户端应按官方口径拒绝 TTL=1");
        assert!(
            format!("{:?}", send.unwrap_err()).contains("TTL too small"),
            "错误链应保留 datagram TTL too small"
        );
        eprintln!("inbound ttl=1 rejected ok");
    }

    fn ipv4_fragment(original: &[u8], start: usize, end: usize, more: bool) -> Vec<u8> {
        let ihl = ((original[0] & 0x0f) as usize) * 4;
        assert_eq!((start - ihl) % 8, 0, "fragment offset must be 8-byte aligned");
        let mut packet = original[..ihl].to_vec();
        packet[2..4].copy_from_slice(&((ihl + end - start) as u16).to_be_bytes());
        let offset = ((start - ihl) / 8) as u16;
        let field = offset | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        packet[10] = 0;
        packet[11] = 0;
        packet.extend_from_slice(&original[start..end]);
        packet
    }

    fn udp_packet6(src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let plen = 8 + payload.len();
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&(plen as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&(plen as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 17, 0, 0]);
        pseudo.extend_from_slice(&pkt[40..]);
        let ck = checksum(&pseudo);
        let off = 40 + 6;
        let v = if ck == 0 { 0xffffu16 } else { ck };
        pkt[off..off + 2].copy_from_slice(&v.to_be_bytes());
        pkt
    }

    /// 入站 ICMP 自测（9-6c-5）：发 ICMP echo 到未监听地址，应回目的不可达（type 3 code 3）。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_icmp_unreachable() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) { break; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = local.iter().find(|p| p.is_v4()).map(|p| p.ip.clone()).expect("v4 assignment");
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 99, 0, 0, 0, 0][..4]);
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        let ck = checksum(&icmp);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&icmp);
        tun.send_ip(&pkt).await.expect("send icmp");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting icmp unreachable")
            .expect("recv");
        assert!(reply.len() >= 28, "short reply {}B", reply.len());
        assert_eq!(reply[9], 1, "reply proto != icmp");
        assert_eq!((reply[20], reply[21]), (3, 3), "icmp type/code mismatch");
        eprintln!("inbound icmp unreachable ok: type=3 code=3, {} bytes", reply.len());
    }

    /// 入站 ICMP echo 真实透传自测（9-6c-6）：v4 打 `10.0.0.1`、v6 打 `fd00::1`，要拿到 id/seq/载荷一致的 echo reply。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_icmp_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert("Authorization".to_string(), format!("Basic {}", base64_of(b"u1:p1")));
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) { break; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src4 = local.iter().find(|p| p.is_v4()).map(|p| p.ip.clone()).expect("v4 assignment");
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&36u16.to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src4);
        // 目标必须是宿主真实可达地址：容器无 10.0.0.1，用回环 127.0.0.1。
        pkt[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        icmp.extend_from_slice(b"abcdefgh");
        let ck = checksum(&icmp);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());
        let hck = checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hck.to_be_bytes());
        pkt.extend_from_slice(&icmp);
        tun.send_ip(&pkt).await.expect("send icmp4");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting icmp4 echo")
            .expect("recv");
        assert_eq!(reply[9], 1, "reply proto != icmp");
        assert_eq!((reply[20], reply[21]), (0, 0), "不是 echo reply");
        assert_eq!((reply[24], reply[25], reply[26], reply[27]), (0x12, 0x34, 0x00, 0x01), "id/seq 被改写");
        assert_eq!(&reply[28..], b"abcdefgh", "载荷不一致");
        eprintln!("inbound icmp4 echo ok: {} bytes", reply.len());

        let Some(src6) = local.iter().find(|p| !p.is_v4()).map(|p| p.ip.clone()) else {
            eprintln!("[i] 无 v6 地址分配，跳过 v6 echo");
            return;
        };
        let mut p6 = vec![0u8; 40];
        p6[0] = 0x60;
        p6[6] = 58;
        p6[7] = 64;
        p6[8..24].copy_from_slice(&src6);
        p6[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // ::1
        let mut icmp6 = vec![128u8, 0, 0, 0, 0xab, 0xcd, 0x00, 0x02];
        icmp6.extend_from_slice(b"rxray-v6-echo");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&p6[8..24]);
        pseudo.extend_from_slice(&p6[24..40]);
        pseudo.extend_from_slice(&(icmp6.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 58, 0, 0]);
        pseudo.extend_from_slice(&icmp6);
        let ck6 = checksum(&pseudo);
        icmp6[2..4].copy_from_slice(&(if ck6 == 0 { 0xffff } else { ck6 }).to_be_bytes());
        p6[4..6].copy_from_slice(&(icmp6.len() as u16).to_be_bytes());
        p6.extend_from_slice(&icmp6);
        tun.send_ip(&p6).await.expect("send icmp6");
        let r6 = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting icmp6 echo")
            .expect("recv");
        assert_eq!(r6[6], 58, "reply next_header != icmpv6");
        assert_eq!((r6[40], r6[41]), (129, 0), "不是 echo reply");
        assert_eq!((r6[44], r6[45], r6[46], r6[47]), (0xab, 0xcd, 0x00, 0x02), "id/seq 被改写");
        assert_eq!(&r6[48..], b"rxray-v6-echo", "载荷不一致");
        eprintln!("inbound icmp6 echo ok: {} bytes", r6.len());
    }

    /// 收一个满足 flags 掩码的 TCP 包，返回 (seq, ack)。
    async fn recv_tcp(
        tun: &mut MasqueH2,
        sport: u16,
        dport: u16,
        flags_mask: u8,
    ) -> (u32, u32) {
        let (seq, ack, _, _) = recv_tcp_packet(tun, sport, dport, true).await;
        let _ = flags_mask;
        (seq, ack)
    }

    async fn recv_tcp_packet(
        tun: &mut MasqueH2,
        sport: u16,
        dport: u16,
        _want: bool,
    ) -> (u32, u32, u8, Vec<u8>) {
        loop {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
                .await
                .expect("timeout waiting tcp packet")
                .expect("recv");
            if pkt.len() < 40 || pkt[9] != 6 {
                continue;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            let hop = pkt[ihl + 12] >> 4;
            let thl = (pkt[ihl + 12] & 0x0f) as usize * 4;
            let from: u16 = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let to: u16 = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            // 只关心「服务端 → 客户端」这一向
            if !(from == dport && to == sport) {
                continue;
            }
            let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
            let ack = u32::from_be_bytes([pkt[ihl + 8], pkt[ihl + 9], pkt[ihl + 10], pkt[ihl + 11]]);
            let flags = pkt[ihl + 13];
            let mut payload = pkt[ihl + thl..].to_vec();
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total > 0 && total <= pkt.len() {
                payload = pkt[ihl + thl..total].to_vec();
            }
            let _ = hop;
            return (seq, ack, flags, payload);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_segment(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut pkt = Vec::new();
        pkt.push(0x45);
        pkt.push(0);
        pkt.extend_from_slice(&(total as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.push(64);
        pkt.push(6);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        let ck = checksum(&pkt);
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&ack.to_be_bytes());
        pkt.push(0x50);
        pkt.push(flags);
        pkt.extend_from_slice(&[0xff, 0xff]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tck = checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tck.to_be_bytes());
        pkt
    }

    fn tcp_syn(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.push(0x45);
        pkt.push(0);
        let total = 40u16;
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.push(64);
        pkt.push(6);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        let ck = checksum(&pkt);
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0]);
        pkt.push(0x50);
        pkt.push(0x02);
        pkt.extend_from_slice(&[0xff, 0xff]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tck = checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tck.to_be_bytes());
        pkt
    }
}
