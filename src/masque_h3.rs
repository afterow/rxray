//! masque over HTTP/3（CONNECT-IP，RFC 9484）。
//!
//! 官方 26.11.9 的 masque 传输在 ALPN 只给 `h3`（或不含 `h2`）时走 QUIC + HTTP/3，
//! `:protocol: connect-ip`，数据面用 QUIC DATAGRAM（载荷前缀 `contextID`，整条 datagram
//! 前由 QUIC 层带 quarter stream ID）。
//!
//! 上游 `h3 0.0.8` 的 `ext::Protocol` 是封闭枚举，只有 `webtransport` / `connect-udp`，
//! 无法构造 `connect-ip` 请求；且该版本没有任何 QUIC DATAGRAM 收发 API。因此这里：
//! 1. 用 `vendor/h3` 的本地补丁补上 `Protocol::CONNECT_IP`（只改 `ext.rs`）；
//! 2. 数据面绕过 h3 crate，直接拿 `quinn::Connection` 的 `send_datagram` / `read_datagram`。
//!
//! quarter stream ID 取首个客户端双向流的编号（0），即本模块每个连接只发一条 CONNECT 请求。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use http::Request;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// 接受任意服务端证书（masque 的 `allowSelfSigned` 语义），TLS1.3 握手签名仍校验。
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_tls() -> io::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: tls: {e}")))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    cfg.dangerous()
        .set_certificate_verifier(Arc::new(AnyCert(provider)));
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}

fn quic_client_config() -> io::Result<quinn::ClientConfig> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls()?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("masque-h3: quic tls: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    // 开启 QUIC DATAGRAM（None 表示禁用入向 datagram）。
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// 一条 CONNECT-IP 隧道：控制面走 HTTP/3 请求流（capsule），数据面走 QUIC DATAGRAM。
pub struct ConnectIpTunnel {
    qconn: quinn::Connection,
    send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    status: http::StatusCode,
}

impl ConnectIpTunnel {
    pub fn status(&self) -> http::StatusCode {
        self.status
    }

    /// 发一条 capsule（写成 H3 DATA 帧，载荷即 capsule 字节）。
    pub async fn send_capsule(&mut self, capsule: Vec<u8>) -> io::Result<()> {
        self.send
            .send_data(Bytes::from(capsule))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: send capsule: {e}")))
    }

    /// 读下一块 DATA，返回其中的 capsule 原始字节（调用方自行 `parse_capsules`）。
    pub async fn recv_data(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.recv.recv_data().await {
            Ok(Some(mut buf)) => {
                use bytes::Buf;
                let data = buf.copy_to_bytes(buf.remaining());
                Ok(Some(data.to_vec()))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(io::Error::new(
                io::ErrorKind::Other,
                format!("masque-h3: recv data: {e}"),
            )),
        }
    }

    /// 发一个内层 IP 包：QUIC DATAGRAM = `quarterStreamId` + `contextID(0)` + IP 包。
    pub fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        // 首个客户端双向流按 RFC 9000 编号为 0，quarter stream ID 即 0。
        let mut body = Vec::with_capacity(2 + packet.len());
        // 调试开关：MASQUE_H3_QSID 可覆盖 quarter stream ID（varint 单字节，0..63）。
        let qsid = std::env::var("MASQUE_H3_QSID")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(0);
        body.push(qsid & 0x3f);
        body.push(0x00); // contextID = 0
        body.extend_from_slice(packet);
        self.qconn
            .send_datagram(Bytes::from(body))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: send datagram: {e}")))
    }

    /// 读一个内层 IP 包（剥掉 QUIC 层的 quarter stream ID 后，再去掉 contextID）。
    pub async fn recv_packet(&mut self) -> io::Result<Option<Vec<u8>>> {
        let dg = match self.qconn.read_datagram().await {
            Ok(d) => d,
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("masque-h3: read datagram: {e}"),
                ))
            }
        };
        // quarter stream ID 由 QUIC 层剥离后才会交到这里（quinn 只给应用载荷），
        // 因此首字节就是 contextID。
        let data = dg.to_vec();
        if data.is_empty() {
            return Ok(None);
        }
        if data[0] != 0 {
            // 非 0 contextID：当前只用一个上下文，直接丢弃。
            return Ok(None);
        }
        Ok(Some(data[1..].to_vec()))
    }
}

/// 拨号并完成 CONNECT-IP 握手，返回隧道（`status` 为服务端响应码）。
pub async fn dial(
    addr: SocketAddr,
    server_name: &str,
    authority: &str,
    path: &str,
    user: &str,
    pass: &str,
) -> io::Result<ConnectIpTunnel> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(quic_client_config()?);
    let qconn = endpoint
        .connect(addr, server_name)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: quic connect: {e}")))?
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: quic handshake: {e}")))?;

    let (h3_conn, mut send_request) = h3::client::builder()
        .enable_datagram(true)
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(qconn.clone()))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: h3 client: {e}")))?;
    // h3 连接自带驱动任务，句柄不能 drop（否则控制流被拆掉）。
    std::mem::forget(h3_conn);

    let uri = format!("https://{authority}{path}");
    let mut req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(&uri)
        .header("capsule-protocol", "?1")
        .header(
            "authorization",
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))),
        )
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("masque-h3: request: {e}")))?;
    req.extensions_mut().insert(h3::ext::Protocol::CONNECT_IP);

    let stream = send_request
        .send_request(req)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: send request: {e}")))?;
    let (send, mut recv) = stream.split();
    let resp = recv
        .recv_response()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("masque-h3: response: {e}")))?;
    Ok(ConnectIpTunnel {
        qconn,
        send,
        recv,
        status: resp.status(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 探针：连官方 h3 入站，完成 CONNECT-IP 并打印状态码。
    /// `MASQUE_H3=127.0.0.1:39400 MASQUE_H3_HOST=localhost cargo test -- --ignored masque_h3`
    #[tokio::test]
    #[ignore]
    async fn probe_official_h3_connect_ip() {
        let dest: SocketAddr = std::env::var("MASQUE_H3").expect("MASQUE_H3").parse().unwrap();
        let host = std::env::var("MASQUE_H3_HOST").unwrap_or_else(|_| "localhost".into());
        let authority = format!("{host}:{}", dest.port());
        let mut t = dial(dest, &host, &authority, crate::masque::DEFAULT_PATH, "u1", "p1")
            .await
            .expect("dial");
        eprintln!("[probe] status={}", t.status());
        assert_eq!(t.status(), http::StatusCode::OK, "CONNECT-IP 未被接受");

        // 1) 申请地址 → 期望 ADDRESS_ASSIGN
        t.send_capsule(crate::masque::encode_address_request(
            &crate::masque::default_address_requests(),
        ))
        .await
        .expect("send ADDRESS_REQUEST");
        let mut assigned: Vec<crate::masque::AssignedAddress> = Vec::new();
        for _ in 0..20 {
            let Some(chunk) = t.recv_data().await.expect("recv data") else {
                break;
            };
            for cap in crate::masque::parse_capsules(&chunk).expect("parse capsules") {
                if cap.type_id == crate::masque::CAPSULE_ADDRESS_ASSIGN {
                    assigned = crate::masque::parse_address_assign(&cap.payload).expect("assign");
                }
            }
            if !assigned.is_empty() {
                break;
            }
        }
        assert!(!assigned.is_empty(), "未收到 ADDRESS_ASSIGN");
        eprintln!(
            "[probe] assigned: {:?}",
            assigned.iter().map(|a| a.prefix.to_string()).collect::<Vec<_>>()
        );

        // 2) 数据面：QUIC DATAGRAM 发 ICMP echo 到 127.0.0.1，期望 echo reply
        let src = assigned
            .iter()
            .find(|a| a.prefix.is_v4())
            .map(|a| a.prefix.ip.clone())
            .expect("无 v4 分配");
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        let ck = crate::masque::ipv4_hdr_checksum(&icmp);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());
        let hck = crate::masque::ipv4_hdr_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hck.to_be_bytes());
        pkt.extend_from_slice(&icmp);
        t.send_packet(&pkt).expect("send datagram");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), t.recv_packet())
            .await
            .expect("等待 h3 datagram 回包超时")
            .expect("recv packet")
            .expect("空 datagram");
        assert_eq!(reply[9], 1, "回包不是 ICMP");
        assert_eq!((reply[20], reply[21]), (0, 0), "不是 echo reply");
        eprintln!("[probe] h3 datagram echo ok: {} bytes", reply.len());
    }
}
