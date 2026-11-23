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
                    if send.send_data(Bytes::from(cap), false).is_err() {
                        return Ok(());
                    }
                    let routes = pool_routes(&pool);
                    let cap = masque::encode_route_advertisement(&routes);
                    if send.send_data(Bytes::from(cap), false).is_err() {
                        return Ok(());
                    }
                }
                // DATAGRAM：数据面留待 9-6c-2，这里先计数，避免静默丢包。
                masque::CAPSULE_DATAGRAM => {
                    eprintln!("rxray: masque/h2 datagram {}B (data plane pending 9-6c-2)", payload.len());
                }
                _ => {}
            }
        }
    }
    let _ = send.send_data(Bytes::new(), true);
    Ok(())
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
