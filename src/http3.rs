//! XHTTP over HTTP/3 (QUIC). Xray selects version 3 only when the TLS ALPN
//! list is exactly `h3`, so this path always has its own TLS over QUIC and does
//! not reuse the custom TLS/REALITY stack.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use http::{Request, Response};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::unbounded_channel;

use crate::xhttp::{XhttpConfig, XhttpStream};

/// Accept exactly the peer certificate whose SHA-256 equals `pin` (Xray's
/// `pinnedPeerCertSha256`), delegating signature checks to the ring provider.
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

/// Trust either a pinned peer certificate or the CA file at `ca_path`.
fn client_tls(ca_path: Option<&str>, pin: Option<&str>) -> io::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if let Some(pin) = pin {
        let raw = hex::decode(pin.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: bad pin: {e}")))?;
        let pin: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "h3: pin must be 32 bytes"))?;
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3: tls: {e}")))?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        cfg.dangerous().set_certificate_verifier(Arc::new(PinnedCertVerifier {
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
            let cert = cert.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("h3: ca parse: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("h3: ca add: {e}")))?;
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "h3: RXRAY_H3_CA is required (pinned CA file)",
        ));
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3: tls: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}


async fn quic_client_config(ca: Option<&str>, pin: Option<&str>) -> io::Result<quinn::ClientConfig> {
    let tls = client_tls(ca, pin)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: quic tls: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(Arc::new(quinn::TransportConfig::default()));
    Ok(cfg)
}

pub async fn connect(
    addr: SocketAddr,
    server_name: &str,
    cfg: &XhttpConfig,
    pin: Option<&str>,
) -> io::Result<XhttpStream> {
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let ca = std::env::var("RXRAY_H3_CA").ok();
    let bind: SocketAddr = if addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(quic_client_config(ca.as_deref(), pin).await?);
    let conn = endpoint
        .connect(addr, server_name)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3: quic connect: {e}")))?
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3: quic connect: {e}")))?;
    if dbg {
        eprintln!("H3DBG quic connected");
    }
    // The endpoint owns the QUIC driver task; keep it alive for the tunnel's life.
    std::mem::forget(endpoint);

    let (h3, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3: client: {e}")))?;
    // Polling `Connection::poll_close` would tear the tunnel down once the
    // request handle is dropped, so keep the h3 connection handle alive.
    std::mem::forget(h3);

    let host = cfg.host.clone().unwrap_or_else(|| server_name.to_string());
    let uri = format!("https://{}{}", host, cfg.normalized_path());
    let pad_len = 100 + (rand::random::<u16>() as usize % 901);
    let referer = format!("https://{}{}?x_padding={}", host, cfg.normalized_path(), "X".repeat(pad_len));
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("referer", referer)
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: request: {e}")))?;
    let stream = send_request
        .send_request(req)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3: send: {e}")))?;

    let (mut send, mut recv) = stream.split();
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if send.send_data(Bytes::from(chunk)).await.is_err() {
                return;
            }
        }
        // stream-one keeps the request body open after the uplink half-closes;
        // the tunnel ends when the whole QUIC connection goes away.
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

pub async fn serve<F, Fut>(addr: SocketAddr, cert_path: &str, key_path: &str, handler: F) -> io::Result<()>
where
    F: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3: tls: {e}")))?
        .with_no_client_auth()
        .with_single_cert(load_cert(cert_path)?, load_key(key_path)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("h3: cert/key: {e}")))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h3: quic tls: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_cfg.transport_config(Arc::new(quinn::TransportConfig::default()));
    let endpoint = quinn::Endpoint::server(server_cfg, addr)?;
    let handler = Arc::new(handler);
    loop {
        let Some(connecting) = endpoint.accept().await else { break };
        let handler = handler.clone();
        tokio::spawn(async move {
            let Ok(conn) = connecting.await else { return };
            let Ok(mut h3) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await else {
                return;
            };
            let Ok(Some(resolver)) = h3.accept().await else { return };
            let Ok((req, stream)) = resolver.resolve_request().await else { return };
            if req.method() != http::Method::POST {
                return;
            }
            let stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes> = stream;
            let mut stream = stream;
            let resp = Response::builder().status(200).body(()).unwrap_or_else(|_| Response::new(()));
            if stream.send_response(resp).await.is_err() {
                return;
            }
            handler(server_stream(stream)).await;
        });
    }
    Ok(())
}

fn load_cert(path: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read(path).map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("h3: cert: {e}")))?;
    rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
        .collect::<Result<_, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("h3: cert parse: {e}")))
}

fn load_key(path: &str) -> io::Result<PrivateKeyDer<'static>> {
    let pem = std::fs::read(path).map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("h3: key: {e}")))?;
    rustls_pemfile::private_key(&mut std::io::Cursor::new(pem))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("h3: key parse: {e}")))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "h3: no private key"))
}

/// Server half: request body → uplink, downlink → response body (chunked by h3 DATA frames).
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
