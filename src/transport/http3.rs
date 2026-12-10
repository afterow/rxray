//! 基于 HTTP/3（QUIC）的 XHTTP。只有当 TLS ALPN
//! 列表恰好是 `h3` 时 xray 才选版本 3，因此这条路径自带 QUIC 上的 TLS，
//! 不复用自定义的 TLS/REALITY 栈。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use http::{Request, Response};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::unbounded_channel;

use crate::xhttp::{XhttpConfig, XhttpStream};

/// 只接受 SHA-256 等于 `pin` 的对端证书（对应 xray 的
/// `pinnedPeerCertSha256`），签名校验交给 ring provider。
#[derive(Debug)]
struct PinnedCertVerifier {
    pin: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        if digest.as_slice() == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(CertificateError::BadEncoding))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// 信任钉住的证书，或 `ca_path` 指定的 CA 文件。
fn client_tls(ca_path: Option<&str>, pin: Option<&str>) -> io::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if let Some(pin) = pin {
        let raw = hex::decode(pin.trim()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("h3: bad pin: {e}"))
        })?;
        let pin: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "h3: pin must be 32 bytes"))?;
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("h3: tls: {e}")))?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        cfg.dangerous()
            .set_certificate_verifier(Arc::new(PinnedCertVerifier {
                pin,
                algs: provider.signature_verification_algorithms,
            }));
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        return Ok(cfg);
    }
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = ca_path {
        let pem = std::fs::read(path)
            .map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("h3: ca {path}: {e}")))?;
        let mut reader = std::io::Cursor::new(pem);
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("h3: ca parse: {e}"))
            })?;
            roots.add(cert).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("h3: ca add: {e}"))
            })?;
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "h3: RXRAY_H3_CA is required (pinned CA file)",
        ));
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("h3: tls: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}

/// 接受任意证书（对应 masque 客户端的 `allowSelfSigned` 扩展语义）。
#[derive(Debug)]
struct AnyCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// masque 出站 h3 的 QUIC 客户端配置：pin / pcs·vcn 策略 / allowSelfSigned 三选一，
/// 判定顺序与 h2 分支的 `use_policy` 一致；ALPN 固定 `h3`，DATAGRAM 双向缓冲必开。
pub(crate) fn masque_client_config(
    pin: Option<[u8; 32]>,
    policy: &crate::peer_verify::TlsClientPolicy,
    sni: &str,
    allow_self_signed: bool,
    keep_alive: Option<std::time::Duration>,
    quic: Option<&crate::config::QuicParams>,
    initial_mtu: Option<u16>,
    warp: Option<&crate::transport::masque_warp::WarpCert>,
    warp_pin: Option<&[u8]>,
) -> io::Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let use_policy = !policy.is_empty() && (!allow_self_signed || policy.has_explicit_rules());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("masque/h3: tls: {e}")))?;
    let builder = builder.with_root_certificates(rustls::RootCertStore::empty());
    // WARP：客户端必须出示自签 ECDSA 证书（官方 `GetClientCertificate`）。
    let mut cfg = match warp {
        Some(w) => {
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(w.pkcs8_der.clone()),
            );
            builder
                .with_client_auth_cert(
                    vec![rustls::pki_types::CertificateDer::from(w.cert_der.clone())],
                    key,
                )
                .map_err(|e| io::Error::other(format!("masque/h3: warp client cert: {e}")))?
        }
        None => builder.with_no_client_auth(),
    };
    let verifier: Arc<dyn ServerCertVerifier> = if let Some(spki) = warp_pin {
        // 官方 warp：跳过链校验，只按 SPKI 原始字节钉对端。
        Arc::new(crate::transport::masque_warp::WarpSpkiVerifier {
            expected: spki.to_vec(),
            provider: provider.clone(),
        })
    } else if let Some(pin) = pin {
        Arc::new(PinnedCertVerifier {
            pin,
            algs: provider.signature_verification_algorithms,
        })
    } else if use_policy {
        policy.verifier(provider.clone())
    } else if allow_self_signed {
        Arc::new(AnyCertVerifier {
            algs: provider.signature_verification_algorithms,
        })
    } else {
        let p = crate::peer_verify::TlsClientPolicy::with_system_roots(sni);
        p.verifier(provider.clone())
    };
    cfg.dangerous().set_certificate_verifier(verifier);
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(cfg).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("masque/h3: quic tls: {e}"),
        )
    })?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    // 官方 h3：`MaxIdleTimeout` 缺省 30s，`KeepAlivePeriod` 取 quicParams / 客户端缺省。
    let plan = masque_quic_plan(quic);
    transport.max_idle_timeout(plan.idle_timeout.and_then(|t| t.try_into().ok()));
    // 官方 `dialer.go:74-79`：`quicParams.keepAlivePeriod` 优先；为 0 时才回落到
    // `masqueSettings` 的 `hKeepAlivePeriod`（0 → quic-go H3 缺省 10s，负数 → 关闭）。
    let ka = match plan.keep_alive {
        Some(v) => v,
        None => keep_alive.filter(|p| !p.is_zero()),
    };
    if let Some(p) = ka {
        transport.keep_alive_interval(Some(p));
    }
    if let Some(n) = plan.stream_window {
        if let Ok(v) = quinn::VarInt::try_from(n) {
            transport.stream_receive_window(v);
        }
    }
    if let Some(n) = plan.conn_window {
        if let Ok(v) = quinn::VarInt::try_from(n) {
            transport.receive_window(v);
        }
    }
    if let Some(m) = initial_mtu {
        // 底层 socket 挂了 finalmask 包装层时，quinn 的 DPLPMTUD 探不到真实 MTU，
        // 会钉在 1280 的初始值上，`max_datagram_size` 掉到 1200 出头、隧道包长不足。
        // 显式抬初始 MTU（半开区间里的保守值 1500），可覆盖默认 1280 的隧道包长。
        transport.initial_mtu(m);
    }
    if plan.no_mtu_discovery {
        // 官方 `disablePathMTUDiscovery` → 关掉 DPLPMTUD，MTU 就钉在 `initial_mtu`。
        transport.mtu_discovery_config(None);
    }
    if let Some(cc) = plan.cc {
        transport.congestion_controller_factory(cc.factory());
        crate::log_line(
            crate::LogLevel::Info,
            &format!("masque h3 出站: 拥塞控制 {}", cc.describe()),
        );
    }
    client.transport_config(Arc::new(transport));
    Ok(client)
}

/// masque h3 出站要落地的 QUIC 参数（官方 `dialer.go` 的 quicConfig 映射）。
pub(crate) struct MasqueQuicPlan {
    pub idle_timeout: Option<std::time::Duration>,
    pub stream_window: Option<u64>,
    pub conn_window: Option<u64>,
    pub no_mtu_discovery: bool,
    /// `quicParams.keepAlivePeriod`：`>0` → 该周期，`<0` → 显式关闭，`None` → 未配置（调用方回落）。
    pub keep_alive: Option<Option<std::time::Duration>>,
    /// `quicParams.maxIncomingStreams`：官方服务端缺省 100（quic-go），客户端强制 -1（不限）。
    pub max_incoming: Option<u64>,
    /// `finalmask.quicParams.congestion` 的运行期落地（reno/bbr/brutal）。
    pub cc: Option<crate::quic_cc::CcPlan>,
}

/// 官方语义：`maxIdleTimeout` 缺省/0 → 30s，正数 → 该秒数，负数 → 不设空闲超时（关掉 idle 判死）。
/// 窗口两档（init / max）在 quinn 里只有单一值，取 max，未配再用 init。
pub(crate) fn masque_quic_plan(quic: Option<&crate::config::QuicParams>) -> MasqueQuicPlan {
    let Some(q) = quic else {
        return MasqueQuicPlan {
            idle_timeout: Some(std::time::Duration::from_secs(30)),
            stream_window: None,
            conn_window: None,
            no_mtu_discovery: false,
            keep_alive: None,
            max_incoming: None,
            // 不配 quicParams 时保持 quinn 默认（new_reno，等价 quic-go 缺省 cubic 档）。
            cc: None,
        };
    };
    let idle_timeout = match q.max_idle_timeout.unwrap_or(0) {
        0 => Some(std::time::Duration::from_secs(30)),
        v if v > 0 => Some(std::time::Duration::from_secs(v as u64)),
        _ => None,
    };
    let pick =
        |max: Option<u64>, init: Option<u64>| max.filter(|v| *v > 0).or(init.filter(|v| *v > 0));
    MasqueQuicPlan {
        idle_timeout,
        stream_window: pick(q.max_stream_receive_window, q.init_stream_receive_window),
        conn_window: pick(q.max_conn_receive_window, q.init_conn_receive_window),
        no_mtu_discovery: q.disable_path_mtu_discovery.unwrap_or(false),
        // 官方 `dialer.go:74-79` / `hub.go:109`：两端都读这个字段；0 表示「没配」。
        keep_alive: match q.keep_alive_period.unwrap_or(0) {
            0 => None,
            v if v > 0 => Some(Some(std::time::Duration::from_secs(v as u64))),
            _ => Some(None),
        },
        max_incoming: q.max_incoming_streams.filter(|v| *v >= 8).map(|v| v as u64),
        // 只有显式写了 congestion 才切控制器；空值保持 quinn 缺省（等价 quic-go 的 cubic）。
        cc: match q
            .congestion
            .as_deref()
            .map(|v| v.trim().to_ascii_lowercase())
        {
            Some(v) if !v.is_empty() => crate::quic_cc::plan(Some(q)).ok(),
            _ => None,
        },
    }
}

/// 把官方 `streamSettings.quicParams` 映射到 quinn `TransportConfig`，
/// xhttp h3 客户端/服务端共用（官方 `splithttp/dialer.go:156-184` 与 hub 服务端同口径）。
/// 窗口取 max、idle 0→30s、keepAlive 正数生效/负数显式关闭、拥塞控制器透传。
fn apply_xhttp_quic_plan(
    transport: &mut quinn::TransportConfig,
    quic: Option<&crate::config::QuicParams>,
) {
    let plan = masque_quic_plan(quic);
    // HTTP/3 DATAGRAM（RFC 9221）缓冲，xhttp 虽不跑 IP 包，保留与 masque 一致的余量。
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    transport.max_idle_timeout(plan.idle_timeout.and_then(|t| t.try_into().ok()));
    if let Some(Some(d)) = plan.keep_alive {
        transport.keep_alive_interval(Some(d));
    }
    if let Some(n) = plan.stream_window {
        if let Ok(v) = quinn::VarInt::try_from(n) {
            transport.stream_receive_window(v);
        }
    }
    if let Some(n) = plan.conn_window {
        if let Ok(v) = quinn::VarInt::try_from(n) {
            transport.receive_window(v);
        }
    }
    if let Some(cc) = plan.cc {
        transport.congestion_controller_factory(cc.factory());
    }
}

pub(crate) async fn quic_client_config(
    ca: Option<&str>,
    pin: Option<&str>,
    quic: Option<&crate::config::QuicParams>,
) -> io::Result<quinn::ClientConfig> {
    let tls = client_tls(ca, pin)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: quic tls: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    apply_xhttp_quic_plan(&mut transport, quic);
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

pub async fn connect(
    addr: SocketAddr,
    server_name: &str,
    cfg: &XhttpConfig,
    pin: Option<&str>,
    via: Option<std::net::IpAddr>,
    quic: Option<&crate::config::QuicParams>,
) -> io::Result<XhttpStream> {
    H3Conn::handshake(addr, server_name, pin, via, quic)
        .await?
        .open_stream_one(cfg)
        .await
}

impl H3Conn {
    pub async fn open_stream_one(&self, cfg: &XhttpConfig) -> io::Result<XhttpStream> {
        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        let send_request = self.handle.clone();
        let mut send_request = send_request.lock().await;

        let ct = if cfg.grpc_content_type() {
            &[("content-type", "application/grpc")][..]
        } else {
            &[][..]
        };
        let (uri, headers) = cfg.http_request(None, None, ct);
        let mut b = Request::builder().method("POST").uri(&uri);
        for (k, v) in &headers {
            b = b.header(k, v);
        }
        let req = b.body(()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("h3: request: {e}"))
        })?;
        let stream = send_request
            .send_request(req)
            .await
            .map_err(|e| io::Error::other(format!("h3: send: {e}")))?;

        let (mut send, mut recv) = stream.split();
        let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(chunk) = up_rx.recv().await {
                if send.send_data(Bytes::from(chunk)).await.is_err() {
                    return;
                }
            }
            // stream-one 在上行半关闭后仍保持请求体打开；
            // 整条 QUIC 连接断开时隧道才结束。
            std::mem::forget(send);
        });

        let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            match recv.recv_response().await {
                Ok(resp) => {
                    if dbg {
                        eprintln!("H3DBG status {}", resp.status());
                    }
                    if resp.status() != http::StatusCode::OK {
                        return;
                    }
                }
                Err(e) => {
                    if dbg {
                        eprintln!("H3DBG response error {e}");
                    }
                    return;
                }
            }
            loop {
                match recv.recv_data().await {
                    Ok(Some(buf)) => {
                        let mut buf = buf;
                        let data = buf.copy_to_bytes(buf.remaining());
                        if dbg {
                            eprintln!("H3DBG down {}B", data.len());
                        }
                        if down_tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        if dbg {
                            eprintln!("H3DBG down error {e}");
                        }
                        break;
                    }
                }
            }
        });

        Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
    }
}

pub async fn serve<F, Fut>(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    trusted: Arc<Vec<String>>,
    handler: F,
    quic: Option<&crate::config::QuicParams>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<()>
where
    F: Fn(XhttpStream, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let tls = crate::tls_cert::rustls_server_config(
        cert_path,
        key_path,
        usage,
        build_chain,
        &["h3"],
        curve_groups,
    )?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: quic tls: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    apply_xhttp_quic_plan(&mut transport, quic);
    server_cfg.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(server_cfg, addr)?;
    let handler = Arc::new(handler);
    loop {
        let Some(connecting) = endpoint.accept().await else {
            break;
        };
        let handler = handler.clone();
        let trusted = trusted.clone();
        tokio::spawn(async move {
            let Ok(conn) = connecting.await else { return };
            let remote = conn.remote_address();
            let Ok(mut h3) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
            else {
                return;
            };
            let Ok(Some(resolver)) = h3.accept().await else {
                return;
            };
            let Ok((req, stream)) = resolver.resolve_request().await else {
                return;
            };
            if req.method() != http::Method::POST {
                return;
            }
            let stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes> = stream;
            let mut stream = stream;
            let resp = Response::builder()
                .status(200)
                .body(())
                .unwrap_or_else(|_| Response::new(()));
            if stream.send_response(resp).await.is_err() {
                return;
            }
            // stream-one 语义：同样按请求头做来源改写（与 hub 路径口径一致）。
            let mut headers = std::collections::HashMap::new();
            for (k, v) in req.headers() {
                headers.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
            }
            let remote = crate::xhttp::xff_from_header_map(&headers, &trusted, remote);
            handler(server_stream(stream), Some(remote)).await;
        });
    }
    Ok(())
}

pub(crate) fn load_cert(path: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read(path)
        .map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("h3: cert: {e}")))?;
    rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
        .collect::<Result<_, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("h3: cert parse: {e}")))
}

pub(crate) fn load_key(path: &str) -> io::Result<PrivateKeyDer<'static>> {
    let pem = std::fs::read(path)
        .map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("h3: key: {e}")))?;
    rustls_pemfile::private_key(&mut std::io::Cursor::new(pem))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("h3: key parse: {e}")))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "h3: no private key"))
}

/// 服务端半边：请求体 → 上行，下行 → 响应体（按 h3 DATA 帧分块）。
fn server_stream(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> XhttpStream {
    let (mut send, mut recv) = stream.split();
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if send.send_data(Bytes::from(chunk)).await.is_err() {
                return;
            }
        }
        let _ = send.finish().await;
    });
    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        loop {
            match recv.recv_data().await {
                Ok(Some(buf)) => {
                    let mut buf = buf;
                    let data = buf.copy_to_bytes(buf.remaining());
                    if down_tx.send(data.to_vec()).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });
    XhttpStream::from_parts(Some(up_tx), down_rx, None)
}

/// 共享的 QUIC/h3 客户端引导：保持 endpoint 与连接
/// 驱动器存活（丢掉任一个都会拆掉隧道）。
type SendHandle = Arc<tokio::sync::Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>>;

async fn client_open(
    addr: SocketAddr,
    server_name: &str,
    pin: Option<&str>,
    via: Option<std::net::IpAddr>,
    quic: Option<&crate::config::QuicParams>,
) -> io::Result<(SendHandle, quinn::Connection)> {
    let ca = std::env::var("RXRAY_H3_CA").ok();
    // `sendThrough`：固定源地址就直接绑它，否则按目标族绑通配地址。
    let bind: SocketAddr = match via {
        Some(ip) => SocketAddr::new(ip, 0),
        None => crate::send_through::wildcard_for(addr),
    };
    // 出站 socket 也吃进程级 `autoOutboundsInterface`：走 `bind_udp` 而不是
    // `Endpoint::client`，否则 `SO_BINDTODEVICE` 没有机会落上去。
    let raw: std::sync::Arc<dyn quinn::AsyncUdpSocket> =
        crate::finalmask_udp::PlainUdpSocket::bind_with_opts_via(
            bind,
            &crate::config::Sockopt::default(),
            via,
        )?;
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        raw,
        std::sync::Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(quic_client_config(ca.as_deref(), pin, quic).await?);
    let conn = endpoint
        .connect(addr, server_name)
        .map_err(|e| io::Error::other(format!("h3: quic connect: {e}")))?
        .await
        .map_err(|e| io::Error::other(format!("h3: quic connect: {e}")))?;
    std::mem::forget(endpoint);
    let (h3, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| io::Error::other(format!("h3: client: {e}")))?;
    std::mem::forget(h3);
    Ok((Arc::new(tokio::sync::Mutex::new(send_request)), conn))
}

fn build_packet_req(
    cfg: &XhttpConfig,
    session: Option<&str>,
    seq: Option<&str>,
    payload: &[u8],
) -> io::Result<Request<()>> {
    let (method, uri, mut headers) = cfg.http_packet_request(session, seq, payload);
    let carries_body = matches!(cfg.uplink_placement(), "body" | "auto");
    if carries_body {
        headers.push((
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        ));
        headers.push(("content-length".to_string(), payload.len().to_string()));
    }
    let mut b = Request::builder().method(method.as_str()).uri(uri);
    for (k, v) in headers {
        b = b.header(k, v);
    }
    b.body(()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("h3: packet request: {e}"),
        )
    })
}

fn build_req(
    cfg: &XhttpConfig,
    method: &str,
    session: Option<&str>,
    seq: Option<&str>,
    extra: &[(&str, &str)],
) -> io::Result<Request<()>> {
    let (uri, headers) = cfg.http_request(session, seq, extra);
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(k, v);
    }
    b.body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: request: {e}")))
}

/// h3 上的 `packet-up`：一条 GET 做下行，每个包一条短 POST 流，
/// 共用同一条 QUIC 连接。
pub async fn connect_packet_up(
    addr: SocketAddr,
    server_name: &str,
    cfg: &XhttpConfig,
    session: &str,
    pin: Option<&str>,
    via: Option<std::net::IpAddr>,
    quic: Option<&crate::config::QuicParams>,
) -> io::Result<XhttpStream> {
    H3Conn::handshake(addr, server_name, pin, via, quic)
        .await?
        .open_packet_up(cfg, session)
        .await
}

pub struct H3Conn {
    handle: SendHandle,
    alive: Arc<std::sync::atomic::AtomicBool>,
}

impl H3Conn {
    pub async fn handshake(
        addr: SocketAddr,
        server_name: &str,
        pin: Option<&str>,
        via: Option<std::net::IpAddr>,
        quic: Option<&crate::config::QuicParams>,
    ) -> io::Result<Arc<H3Conn>> {
        let (handle, conn) = client_open(addr, server_name, pin, via, quic).await?;
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = Arc::clone(&alive);
        tokio::spawn(async move {
            conn.closed().await;
            flag.store(false, std::sync::atomic::Ordering::SeqCst);
        });
        Ok(Arc::new(H3Conn { handle, alive }))
    }

    pub fn alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl H3Conn {
    pub async fn open_packet_up(
        &self,
        cfg: &XhttpConfig,
        session: &str,
    ) -> io::Result<XhttpStream> {
        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        let handle = self.handle.clone();
        let get = build_req(cfg, "GET", Some(session), None, &[])?;
        let get_stream = handle
            .lock()
            .await
            .send_request(get)
            .await
            .map_err(|e| io::Error::other(format!("h3: get: {e}")))?;

        let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let (mut send, mut recv) = get_stream.split();
            let _ = send.finish().await;
            match recv.recv_response().await {
                Ok(resp) if resp.status() == http::StatusCode::OK => {}
                Ok(resp) => {
                    if dbg {
                        eprintln!("H3DBG get status {}", resp.status());
                    }
                    return;
                }
                Err(e) => {
                    if dbg {
                        eprintln!("H3DBG get error {e}");
                    }
                    return;
                }
            }
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut buf)) => {
                        let data = buf.copy_to_bytes(buf.remaining());
                        if down_tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        if dbg {
                            eprintln!("H3DBG get down error {e}");
                        }
                        break;
                    }
                }
            }
        });

        let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
        let cfg_for_task = cfg.clone();
        let session_for_task = session.to_string();
        let handle_for_task = handle.clone();
        tokio::spawn(async move {
            let mut seq: u64 = 0;
            let max = cfg_for_task.max_post_bytes();
            let interval = cfg_for_task.min_interval_ms();
            while let Some(chunk) = up_rx.recv().await {
                for piece in chunk.chunks(max) {
                    let chunk = piece.to_vec();
                    let seq_s = seq.to_string();
                    seq += 1;
                    let req = match build_packet_req(
                        &cfg_for_task,
                        Some(session_for_task.as_str()),
                        Some(&seq_s),
                        &chunk,
                    ) {
                        Ok(r) => r,
                        Err(_) => return,
                    };
                    let st = match handle_for_task.lock().await.send_request(req).await {
                        Ok(s) => s,
                        Err(e) => {
                            if dbg {
                                eprintln!("H3DBG post error {e}");
                            }
                            return;
                        }
                    };
                    let (mut send, mut recv) = st.split();
                    let data = if matches!(cfg_for_task.uplink_placement(), "body" | "auto") {
                        Bytes::from(chunk)
                    } else {
                        Bytes::new()
                    };
                    if send.send_data(data).await.is_err() {
                        return;
                    }
                    let _ = send.finish().await;
                    let _ = recv.recv_response().await;
                    if interval > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(interval)).await;
                    }
                }
            }
            // 保持共享连接打开，供下行使用。
            std::mem::forget(handle.clone());
        });

        Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
    }

    pub async fn open_stream_up(
        &self,
        cfg: &XhttpConfig,
        session: &str,
    ) -> io::Result<XhttpStream> {
        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        let handle = self.handle.clone();
        let get = build_req(cfg, "GET", Some(session), None, &[])?;
        let get_stream = handle
            .lock()
            .await
            .send_request(get)
            .await
            .map_err(|e| io::Error::other(format!("h3: get: {e}")))?;
        let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let (mut send, mut recv) = get_stream.split();
            let _ = send.finish().await;
            match recv.recv_response().await {
                Ok(resp) if resp.status() == http::StatusCode::OK => {}
                Ok(resp) => {
                    if dbg {
                        eprintln!("H3DBG get status {}", resp.status());
                    }
                    return;
                }
                Err(_) => return,
            }
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut buf)) => {
                        let data = buf.copy_to_bytes(buf.remaining());
                        if down_tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        });

        let post = build_req(cfg, "POST", Some(session), None, &[])?;
        let post_stream = handle
            .lock()
            .await
            .send_request(post)
            .await
            .map_err(|e| io::Error::other(format!("h3: post: {e}")))?;
        let (mut send, recv) = post_stream.split();

        let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(chunk) = up_rx.recv().await {
                if send.send_data(Bytes::from(chunk)).await.is_err() {
                    return;
                }
            }
            let _ = send.send_data(Bytes::new()).await;
            // 下行仍需排空，因此先不要结束请求。
            std::mem::forget(send);
            std::mem::forget(recv);
            std::mem::forget(handle.clone());
        });

        Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
    }
}

/// h3 上的 `stream-up`：长 GET 做下行，外加一条长 POST 做上行。
pub async fn connect_stream_up(
    addr: SocketAddr,
    server_name: &str,
    cfg: &XhttpConfig,
    session: &str,
    pin: Option<&str>,
    via: Option<std::net::IpAddr>,
    quic: Option<&crate::config::QuicParams>,
) -> io::Result<XhttpStream> {
    H3Conn::handshake(addr, server_name, pin, via, quic)
        .await?
        .open_stream_up(cfg, session)
        .await
}

/// QUIC 服务端配置（TLS1.3 + 指定 ALPN）。masque 的 h3 分支也复用这一份。
pub(crate) fn server_config(
    cert_path: &str,
    key_path: &str,
    alpn: &[&str],
    quic: Option<&crate::config::QuicParams>,
    curve_groups: &[u16],
) -> io::Result<quinn::ServerConfig> {
    server_config_with_cert(cert_path, key_path, alpn, quic, None, false, curve_groups)
}

/// 同 `server_config`，额外接入 `AUTHORITY_ISSUE` 的按 SNI 签发。
pub(crate) fn server_config_with_cert(
    cert_path: &str,
    key_path: &str,
    alpn: &[&str],
    quic: Option<&crate::config::QuicParams>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<quinn::ServerConfig> {
    let tls = crate::tls_cert::rustls_server_config(
        cert_path,
        key_path,
        usage,
        build_chain,
        alpn,
        curve_groups,
    )?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: quic tls: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    apply_xhttp_quic_plan(&mut transport, quic);
    // 官方服务端 `MaxIncomingStreams` 缺省 100（quic-go）；显式配置时透传到 bidi/uni。
    if let Some(n) = masque_quic_plan(quic).max_incoming {
        if let Ok(v) = quinn::VarInt::try_from(n) {
            transport.max_concurrent_bidi_streams(v);
            transport.max_concurrent_uni_streams(v);
        }
    }
    server_cfg.transport_config(Arc::new(transport));
    Ok(server_cfg)
}

fn build_server_endpoint(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    quic: Option<&crate::config::QuicParams>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<quinn::Endpoint> {
    let server_cfg = server_config_with_cert(
        cert_path,
        key_path,
        &["h3"],
        quic,
        usage,
        build_chain,
        curve_groups,
    )?;
    quinn::Endpoint::server(server_cfg, addr)
}

/// `packet-up` / `stream-up` 的多流 h3 服务端：一条 QUIC 连接
/// 承载下行 GET 与所有上行 POST，各自是独立的请求流。
pub async fn serve_hub<F, Fut>(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    hub: Arc<crate::xhttp::XhttpHub>,
    trusted: Arc<Vec<String>>,
    handler: F,
    quic: Option<&crate::config::QuicParams>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<()>
where
    F: Fn(XhttpStream, Option<SocketAddr>) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let endpoint = build_server_endpoint(
        addr,
        cert_path,
        key_path,
        quic,
        usage,
        build_chain,
        curve_groups,
    )?;
    loop {
        let Some(connecting) = endpoint.accept().await else {
            break;
        };
        let hub = hub.clone();
        let trusted = trusted.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            let Ok(conn) = connecting.await else { return };
            let remote = conn.remote_address();
            let Ok(mut h3) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
            else {
                return;
            };
            loop {
                let resolver = match h3.accept().await {
                    Ok(Some(r)) => r,
                    _ => break,
                };
                let (req, stream) = match resolver.resolve_request().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let hub = hub.clone();
                let trusted = trusted.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    dispatch(req, stream, hub, trusted, handler, Some(remote)).await;
                });
            }
        });
    }
    Ok(())
}

async fn dispatch<F, Fut>(
    req: http::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    hub: Arc<crate::xhttp::XhttpHub>,
    trusted: Arc<Vec<String>>,
    handler: F,
    remote: Option<SocketAddr>,
) where
    F: Fn(XhttpStream, Option<SocketAddr>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let method = req.method().clone();
    let target = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    // `:authority` 在 h3 上是伪头，某些栈不会同步进 `headers`，单独留一份回退值。
    let target_authority = req.uri().authority().map(|a| a.to_string());
    let mut headers = std::collections::HashMap::new();
    for (k, v) in req.headers() {
        headers.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
    }
    if dbg {
        eprintln!("H3DBG server {method} {target}");
    }
    // 官方 splithttp 在 h3 上同样按每个请求的 header 改写来源。
    let remote = remote.map(|r| crate::xhttp::xff_from_header_map(&headers, &trusted, r));

    let (mut send, mut recv) = stream.split();
    let status = |code: u16| {
        Response::builder()
            .status(code)
            .body(())
            .unwrap_or_else(|_| Response::new(()))
    };

    // 官方 `hub.go:98-108`：先校验 Host（失败 404），再校验 path 前缀（失败 404）。
    // h3 的 `:authority` 不一定落进 `headers`（官方 quic-go 只发伪头），
    // 因此与 h2 侧 `http2.rs` 同口径：优先 Host 头，回落到 URI authority。
    let host_header = headers
        .get("host")
        .map(String::as_str)
        .filter(|h| !h.is_empty())
        .or(target_authority.as_deref())
        .unwrap_or_default();
    if !crate::xhttp::validate_host(host_header, &hub.cfg().host) {
        let _ = send.send_response(status(404)).await;
        let _ = send.finish().await;
        return;
    }
    let path_only = target.split('?').next().unwrap_or("/");
    let want_path = crate::xhttp::normalize_path(&hub.cfg().path);
    if !path_only.starts_with(&want_path) {
        let _ = send.send_response(status(404)).await;
        let _ = send.finish().await;
        return;
    }

    let (session, seq, padding) = match hub.cfg().extract_meta(&headers, &target) {
        Some(v) => v,
        None => {
            let _ = send.send_response(status(400)).await;
            let _ = send.finish().await;
            return;
        }
    };

    if dbg {
        eprintln!("XDBG server {method} {path_only} seq={seq:?}");
    }

    // 官方 `hub.go:157-161,202-206,244-248` 的 mode 门禁：错配形态直接 400。
    if let Err((code, msg)) =
        crate::xhttp::validate_mode_gate(hub.cfg(), &session, seq.as_deref(), method.as_str())
    {
        if dbg {
            eprintln!("XDBG srv mode gate reject: {msg}");
        }
        let _ = send.send_response(status(code)).await;
        let _ = send.finish().await;
        return;
    }

    if seq.is_some() && (method == http::Method::POST || method == http::Method::GET) {
        // packet-up：载荷走 body，或走 header/cookie；seq 必须是十进制 uint64。
        let limit = hub.cfg().max_post_limit();
        let carried = matches!(hub.cfg().uplink_placement(), "body" | "auto");
        let mut data = Vec::new();
        if carried {
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut buf)) => {
                        let d = buf.copy_to_bytes(buf.remaining());
                        if data.len() + d.len() > limit {
                            let _ = send.send_response(status(413)).await;
                            let _ = send.finish().await;
                            return;
                        }
                        data.extend_from_slice(&d);
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        }
        let payload = match hub
            .cfg()
            .extract_payload(&headers, if carried { Some(data) } else { None })
        {
            Some(p) => p,
            None => {
                let _ = send.send_response(status(400)).await;
                let _ = send.finish().await;
                return;
            }
        };
        if payload.len() > limit {
            let _ = send.send_response(status(413)).await;
            let _ = send.finish().await;
            return;
        }
        let seq_num: u64 = match seq.as_deref().unwrap_or("").parse() {
            Ok(v) => v,
            Err(_) => {
                let _ = send.send_response(status(500)).await;
                let _ = send.finish().await;
                return;
            }
        };
        // 走 packet-up 重组队列（seq 乱序/重复/背压），对齐 h1 `push_packet`。
        if let Err(e) = hub.push_packet(&session, seq_num, payload).await {
            if dbg {
                eprintln!("XDBG srv packet push failed: {e:?}");
            }
            let _ = send.send_response(status(500)).await;
            let _ = send.finish().await;
            return;
        }
        let resp = Response::builder()
            .status(200)
            .header("cache-control", "no-store")
            .body(())
            .unwrap_or_else(|_| Response::new(()));
        let _ = send.send_response(resp).await;
        let _ = send.finish().await;
        return;
    }

    if method == http::Method::POST {
        // stream-up：请求体本身就是上行长连（seq 为空）。单 reader CAS，
        // 同一会话第二条 POST 对齐官方 409（upload_queue.go:41-43 → hub.go:215-218）。
        if !hub.acquire_stream_reader(&session).await {
            if dbg {
                eprintln!("XDBG srv stream-up reader already exists -> 409");
            }
            let _ = send.send_response(status(409)).await;
            let _ = send.finish().await;
            return;
        }
        // 保活门：Referer 非空，或 obfs padding 命中，且 scStreamUpServerSecs 为正。
        let referer_present = headers
            .get("referer")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let keepalive = crate::xhttp::stream_up_keepalive_enabled(
            hub.cfg(),
            referer_present,
            !padding.is_empty(),
        );
        let ka_cfg = hub.cfg().clone();
        let resp = Response::builder()
            .status(200)
            .header("content-type", "application/octet-stream")
            .header("cache-control", "no-store")
            .header("x-accel-buffering", "no")
            .body(())
            .unwrap_or_else(|_| Response::new(()));
        if send.send_response(resp).await.is_err() {
            hub.release_stream_reader(&session).await;
            return;
        }
        tokio::spawn(async move {
            let mut ka_dur = if keepalive {
                Some(ka_cfg.stream_up_keepalive_interval())
            } else {
                None
            };
            loop {
                // 保活定时器每轮重建，间隔按官方 rand([From,To]) 随机。
                let ka_wait = ka_dur;
                let ka_sleep = async move {
                    match ka_wait {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::pin!(ka_sleep);
                tokio::select! {
                    next = recv.recv_data() => {
                        match next {
                            Ok(Some(mut buf)) => {
                                let d = buf.copy_to_bytes(buf.remaining());
                                if hub.push_stream_chunk(&session, d.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => break,
                        }
                    }
                    _ = &mut ka_sleep => {
                        // 周期写 X 填充到 POST 响应体；客户端 uploadOnly 丢弃，不污染隧道。
                        let chunk = ka_cfg.padding_value().into_bytes();
                        if send.send_data(Bytes::from(chunk)).await.is_err() {
                            break;
                        }
                        ka_dur = Some(ka_cfg.stream_up_keepalive_interval());
                    }
                }
            }
            let _ = send.finish().await;
            // 上行长连结束：释放 CAS 并关闭上行通道，让 GET 下行读到 EOF。
            hub.release_stream_reader(&session).await;
            hub.close_uplink(&session).await;
        });
        return;
    }

    if method == http::Method::GET {
        let up_rx = match hub.open_down(&session).await {
            Some(rx) => rx,
            None => {
                let _ = send.send_response(status(409)).await;
                let _ = send.finish().await;
                return;
            }
        };
        // 对齐 h1 GET：非 obfs 响应固定写一次性 X-Padding 头，SSE 头可被 no_sse_header 关闭。
        let mut builder = Response::builder()
            .status(200)
            .header("cache-control", "no-store")
            .header("x-accel-buffering", "no")
            .header("x-padding", hub.cfg().padding_value());
        if !hub.cfg().no_sse_header {
            builder = builder.header("content-type", "text/event-stream");
        }
        let resp = builder.body(()).unwrap_or_else(|_| Response::new(()));
        if send.send_response(resp).await.is_err() {
            return;
        }
        let (down_tx, mut down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(chunk) = down_rx.recv().await {
                if send.send_data(Bytes::from(chunk)).await.is_err() {
                    return;
                }
            }
            let _ = send.finish().await;
        });
        let stream = XhttpStream::from_parts(Some(down_tx), up_rx, None);
        handler(stream, remote).await;
        return;
    }

    let _ = send.send_response(status(405)).await;
    let _ = send.finish().await;
}

#[cfg(test)]
mod masque_quic_tests {
    use super::*;
    use crate::config::QuicParams;

    fn q() -> QuicParams {
        QuicParams::default()
    }

    #[test]
    fn masque_quic_plan_defaults_and_overrides() {
        // 未配置：idle 30s、窗口用 quinn 缺省、MTU 发现保持开启（对齐官方 quic-go 缺省）。
        let p = masque_quic_plan(None);
        assert_eq!(p.idle_timeout, Some(std::time::Duration::from_secs(30)));
        assert!(p.stream_window.is_none() && p.conn_window.is_none());
        assert!(!p.no_mtu_discovery);

        let mut a = q();
        a.max_idle_timeout = Some(5);
        a.max_stream_receive_window = Some(20 * 1024 * 1024);
        a.init_stream_receive_window = Some(8 * 1024 * 1024);
        a.init_conn_receive_window = Some(16 * 1024 * 1024);
        a.disable_path_mtu_discovery = Some(true);
        let p = masque_quic_plan(Some(&a));
        assert_eq!(p.idle_timeout, Some(std::time::Duration::from_secs(5)));
        assert_eq!(p.stream_window, Some(20 * 1024 * 1024), "窗口取 max");
        assert_eq!(p.conn_window, Some(16 * 1024 * 1024), "缺 max 时取 init");
        assert!(p.no_mtu_discovery);

        let mut b = q();
        b.max_idle_timeout = Some(0);
        assert_eq!(
            masque_quic_plan(Some(&b)).idle_timeout,
            Some(std::time::Duration::from_secs(30))
        );
        b.max_idle_timeout = Some(-1);
        assert_eq!(
            masque_quic_plan(Some(&b)).idle_timeout,
            None,
            "负数关掉空闲超时"
        );
        b.max_idle_timeout = Some(-1);
        b.keep_alive_period = Some(-1);
        assert!(masque_quic_plan(Some(&b)).stream_window.is_none());
    }

    #[test]
    fn masque_quic_plan_keepalive_and_max_incoming() {
        // 官方 `dialer.go:74-79`：`keepAlivePeriod` 0 = 没配（回落 xmux/10s），正数 = 该周期，负数 = 关闭。
        let p = masque_quic_plan(None);
        assert_eq!(p.keep_alive, None, "未配置时交给调用方回落");
        assert_eq!(p.max_incoming, None);

        let mut a = q();
        a.keep_alive_period = Some(0);
        assert_eq!(masque_quic_plan(Some(&a)).keep_alive, None);
        a.keep_alive_period = Some(7);
        assert_eq!(
            masque_quic_plan(Some(&a)).keep_alive,
            Some(Some(std::time::Duration::from_secs(7)))
        );
        a.keep_alive_period = Some(-1);
        assert_eq!(
            masque_quic_plan(Some(&a)).keep_alive,
            Some(None),
            "负数显式关闭"
        );

        // `maxIncomingStreams` 与 hysteria 同口径：< 8 视为没配（官方 quic-go 缺省 100）。
        let mut b = q();
        b.max_incoming_streams = Some(4);
        assert_eq!(masque_quic_plan(Some(&b)).max_incoming, None);
        b.max_incoming_streams = Some(512);
        assert_eq!(masque_quic_plan(Some(&b)).max_incoming, Some(512));
    }

    #[tokio::test]
    async fn xhttp_quic_client_config_accepts_quic_params() {
        // 无 quicParams：用钉住证书建客户端配置（client_tls 无 CA 时要求 pin）。
        let pin = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be";
        assert!(quic_client_config(None, Some(pin), None).await.is_ok());
        // 显式 quicParams（窗口/idle/keepAlive/最大流）应被 quinn 接受并完成 VarInt 转换。
        let q = QuicParams {
            max_idle_timeout: Some(30),
            keep_alive_period: Some(10),
            max_stream_receive_window: Some(262144),
            max_conn_receive_window: Some(262144),
            max_incoming_streams: Some(100),
            ..QuicParams::default()
        };
        assert!(quic_client_config(None, Some(pin), Some(&q)).await.is_ok());
    }

    #[test]
    fn xhttp_server_config_accepts_quic_params() {
        let cert = concat!(env!("CARGO_MANIFEST_DIR"), "/testenv/certs/h3.crt");
        let key = concat!(env!("CARGO_MANIFEST_DIR"), "/testenv/certs/h3.key");
        // 无 quicParams 与显式 quicParams 都应能构造服务端配置（含 max_concurrent_streams）。
        assert!(server_config(cert, key, &["h3"], None, &[]).is_ok());
        let q = QuicParams {
            max_idle_timeout: Some(30),
            keep_alive_period: Some(10),
            max_incoming_streams: Some(100),
            ..QuicParams::default()
        };
        assert!(server_config(cert, key, &["h3"], Some(&q), &[]).is_ok());
    }
}
