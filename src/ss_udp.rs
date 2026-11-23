//! Legacy shadowsocks (AEAD) UDP relay: SIP002 packet format.
//!
//! Every datagram is independent: `salt | AEAD(subkey, nonce=0, plaintext)`
//! where `plaintext = ATYP addr port | payload`, and `subkey` is HKDF-SHA1 of
//! the master key with the packet salt ("ss-subkey", as in the TCP stream).

use crate::shadowsocks::{open_udp, seal_udp, Method};
use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// SOCKS-style address header (`ATYP | addr | port`), no payload.
pub fn encode_addr(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            out.push(3);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub fn parse_addr(buf: &[u8]) -> Option<(String, u16, usize)> {
    match *buf.first()? {
        1 => {
            if buf.len() < 7 {
                return None;
            }
            let ip = std::net::Ipv4Addr::from([buf[1], buf[2], buf[3], buf[4]]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((ip.to_string(), port, 7))
        }
        4 => {
            if buf.len() < 19 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((ip.to_string(), port, 19))
        }
        3 => {
            let len = *buf.get(1)? as usize;
            if buf.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&buf[2..2 + len]).to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Some((host, port, 2 + len + 2))
        }
        _ => None,
    }
}

/// One request/reply exchange used by the client side (`socks` UDP associate
/// through a legacy shadowsocks outbound).
pub async fn client_round_trip(
    server: &str,
    method: Method,
    password: &str,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.ok()?;
    sock.connect(server).await.ok()?;
    let mut plain = encode_addr(host, port);
    plain.extend_from_slice(payload);
    let packet = seal_udp(method, password, &plain);
    sock.send(&packet).await.ok()?;
    let mut buf = vec![0u8; 65536];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let plain = open_udp(method, password, &buf[..n])?;
    // The reply header repeats the target; strip it.
    let (_, _, off) = parse_addr(&plain)?;
    Some(plain[off..].to_vec())
}

/// Server side: decrypt each datagram, relay it to the target, encrypt the reply.
pub async fn serve(listen: String, method: Method, password: String) -> io::Result<()> {
    let sock = std::sync::Arc::new(UdpSocket::bind(&listen).await?);
    println!("rxray: shadowsocks udp listening on {listen}");
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let packet = buf[..n].to_vec();
        let sock = sock.clone();
        let password = password.clone();
        tokio::spawn(async move {
            let Some(plain) = open_udp(method, &password, &packet) else {
                eprintln!("rxray: shadowsocks udp: bad packet from {peer}");
                return;
            };
            let Some((host, port, off)) = parse_addr(&plain) else {
                eprintln!("rxray: shadowsocks udp: bad address header");
                return;
            };
            let payload = &plain[off..];
            if let Some((host_ip, _)) = resolve_target(&host, port).await {
                if let Some(delay) = crate::finalrule::server_gate("udp", port, host_ip) {
                    tokio::time::sleep(delay).await;
                    return;
                }
            }
            let up = match UdpSocket::bind("127.0.0.1:0").await {
                Ok(s) => s,
                Err(_) => return,
            };
            let target = format!("{host}:{port}");
            if up.connect(&target).await.is_err() {
                return;
            }
            if up.send(payload).await.is_err() {
                return;
            }
            let mut rbuf = vec![0u8; 65536];
            let reply = match tokio::time::timeout(std::time::Duration::from_secs(5), up.recv(&mut rbuf)).await {
                Ok(Ok(n)) => {
                    let mut plain = encode_addr(&host, port);
                    plain.extend_from_slice(&rbuf[..n]);
                    seal_udp(method, &password, &plain)
                }
                _ => return,
            };
            let _ = sock.send_to(&reply, peer).await;
        });
    }
}

async fn resolve_target(host: &str, port: u16) -> Option<(std::net::IpAddr, u16)> {
    if let Ok(ip) = host.parse() {
        return Some((ip, port));
    }
    let addrs = tokio::net::lookup_host((host, port)).await.ok()?;
    addrs.into_iter().next().map(|a: SocketAddr| (a.ip(), a.port()))
}
