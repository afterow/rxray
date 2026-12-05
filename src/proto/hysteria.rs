//! Hysteria2 出站（QUIC 版）：对齐官方 `transport/internet/hysteria` + `proxy/hysteria`。
//!
//! 协议分层（全部取自官方源码，见 `artifacts/logs/9-5a-hysteria-client-run.log`）：
//!   1. QUIC（quinn 0.11）+ TLS1.3，ALPN 必须是 `h3`；
//!   2. 鉴权：HTTP/3 `POST https://hysteria/auth`，头 `Hysteria-Auth` /
//!      `Hysteria-CC-RX` / `Hysteria-Padding`，应答状态码 `233` 才算通过；
//!   3. TCP：直接 `open_bi()` 一条 QUIC 双工流，首帧是 QUIC varint `0x401`
//!      （`FrameTypeTCPRequest`），随后是
//!      `addrLen varint | addr | padLen varint | padding`；
//!      服务端先回 `status(0=ok) | msgLen varint | msg | padLen varint | padding`，
//!      之后双向就是裸载荷。

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const URL_HOST: &str = "hysteria";
pub const URL_PATH: &str = "/auth";
pub const HEADER_AUTH: &str = "Hysteria-Auth";
pub const HEADER_CC_RX: &str = "Hysteria-CC-RX";
pub const HEADER_PADDING: &str = "Hysteria-Padding";
pub const HEADER_UDP: &str = "Hysteria-UDP";
pub const STATUS_AUTH_OK: u16 = 233;
pub const FRAME_TCP_REQUEST: u64 = 0x401;

/// 官方 `MaxAddressLength` / `MaxPaddingLength`，用来挡住越界输入。
pub const MAX_ADDRESS_LENGTH: u64 = 2048;
pub const MAX_PADDING_LENGTH: u64 = 4096;

// ---------------------------------------------------------------- QUIC varint

/// QUIC 可变长整数长度（RFC 9000 §16）。
pub fn varint_len(v: u64) -> usize {
    if v < 1 << 6 {
        1
    } else if v < 1 << 14 {
        2
    } else if v < 1 << 30 {
        4
    } else if v < 1 << 62 {
        8
    } else {
        panic!("varint 超范围")
    }
}

pub fn varint_put(out: &mut Vec<u8>, v: u64) -> usize {
    match varint_len(v) {
        1 => {
            out.push(v as u8);
            1
        }
        2 => {
            out.push(0x40 | (v >> 8) as u8);
            out.push(v as u8);
            2
        }
        4 => {
            out.push(0x80 | (v >> 24) as u8);
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            out.push(v as u8);
            4
        }
        _ => {
            out.push(0xc0 | (v >> 56) as u8);
            out.push((v >> 48) as u8);
            out.push((v >> 40) as u8);
            out.push((v >> 32) as u8);
            out.push((v >> 24) as u8);
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            out.push(v as u8);
            8
        }
    }
}

/// 从字节串里解一个 varint，返回 (值, 消费字节数)。
pub fn varint_read(buf: &[u8]) -> Option<(u64, usize)> {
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

async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut rest = vec![0u8; len - 1];
    if len > 1 {
        r.read_exact(&mut rest).await?;
    }
    let mut v = (first[0] & 0x3f) as u64;
    for b in rest {
        v = (v << 8) | b as u64;
    }
    Ok(v)
}

// ------------------------------------------------------------------ padding

const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// 官方 `padding.Padding{Min,Max}.String()`：`[Min,Max)` 内随机长度、纯字母数字。
pub fn rand_padding(min: usize, max: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let n = if max > min {
        rng.gen_range(min..max)
    } else {
        min
    };
    (0..n)
        .map(|_| PADDING_CHARS[rng.gen_range(0..PADDING_CHARS.len())] as char)
        .collect()
}

// ------------------------------------------------------------- TCP 帧编解码

/// `WriteTCPRequest`：`addrLen varint | addr | padLen varint | padding`
pub fn encode_tcp_request(addr: &str, padding: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(addr.len() + padding.len() + 16);
    varint_put(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    varint_put(&mut out, padding.len() as u64);
    out.extend_from_slice(padding.as_bytes());
    out
}

/// `ReadTCPRequest`：返回地址串，同时校验长度上限。
pub fn decode_tcp_request(buf: &[u8]) -> Result<(String, usize), String> {
    let (addr_len, mut pos) = varint_read(buf).ok_or("address length 截断")?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return Err(format!("invalid address length {addr_len}"));
    }
    let end = pos + addr_len as usize;
    if buf.len() < end {
        return Err("address 截断".into());
    }
    let addr = String::from_utf8_lossy(&buf[pos..end]).to_string();
    pos = end;
    let (pad_len, used) = varint_read(&buf[pos..]).ok_or("padding length 截断")?;
    pos += used;
    if pad_len > MAX_PADDING_LENGTH {
        return Err(format!("invalid padding length {pad_len}"));
    }
    pos += pad_len as usize;
    if buf.len() < pos {
        return Err("padding 截断".into());
    }
    Ok((addr, pos))
}

/// `WriteTCPResponse`：`status(0=ok,1=err) | msgLen varint | msg | padLen varint | padding`
pub fn encode_tcp_response(ok: bool, msg: &str, padding: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + padding.len() + 16);
    out.push(if ok { 0 } else { 1 });
    varint_put(&mut out, msg.len() as u64);
    out.extend_from_slice(msg.as_bytes());
    varint_put(&mut out, padding.len() as u64);
    out.extend_from_slice(padding.as_bytes());
    out
}

/// `ReadTCPResponse`：异步版本，解出 (ok, message)。
async fn read_tcp_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(bool, String)> {
    let mut status = [0u8; 1];
    r.read_exact(&mut status).await?;
    let msg_len = read_varint(r).await?;
    if msg_len > 2048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid message length",
        ));
    }
    let mut msg = vec![0u8; msg_len as usize];
    if msg_len > 0 {
        r.read_exact(&mut msg).await?;
    }
    let pad_len = read_varint(r).await?;
    if pad_len > MAX_PADDING_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid padding length",
        ));
    }
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len as usize];
        r.read_exact(&mut pad).await?;
    }
    Ok((status[0] == 0, String::from_utf8_lossy(&msg).to_string()))
}

// -------------------------------------------------------------------- TLS

/// `allowInsecure` 只跳过证书链校验，TLS1.3 握手签名仍然要验（否则等于没握手）。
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

/// `pinnedPeerCertSha256`：只校验叶证书 sha256（官方 pcs 语义）。
#[derive(Debug)]
struct PinnedCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
    hashes: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        use sha2::Digest as _;
        let got: [u8; 32] = sha2::Sha256::digest(end_entity.as_ref()).into();
        if self.hashes.iter().any(|h| h == &got) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "hysteria: pinnedPeerCertSha256 不匹配".to_string(),
            ))
        }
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
            &self.provider.signature_verification_algorithms,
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
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn client_tls(
    server_name: &str,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: &[String],
) -> io::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("hysteria tls: {e}")))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    if !policy.is_empty() {
        // 官方 pcs/vcn：命中叶证书即放行，命中链上证书当锚点，vcn 逐名校验。
        let mut p = policy.clone();
        if p.server_name.is_empty() {
            p.server_name = server_name.to_string();
        }
        cfg.dangerous()
            .set_certificate_verifier(p.verifier(provider));
    }
    // 否则按官方语义用系统 CA（rustls 空根等价于「无信任锚」，运行期握手报 unknown issuer）。
    let _ = server_name;
    // 官方 http3.Transport 强制 ALPN `h3`；配置里给的 alpn 只用于校验一致性。
    if !alpn.is_empty() && !alpn.iter().any(|a| a == "h3") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hysteria: tlsSettings.alpn 必须包含 h3，当前 {:?}", alpn),
        ));
    }
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}

// ------------------------------------------------------------------- 配置

#[derive(Debug, Clone)]
pub struct HysteriaSettings {
    pub address: String,
    pub port: u16,
    pub auth: String,
    pub server_name: String,
    pub alpn: Vec<String>,
    /// `tlsSettings` 的 pcs/vcn 校验策略。
    pub policy: crate::peer_verify::TlsClientPolicy,
    /// `finalmask.udp.udphop`：非空时 QUIC 层走可迁移 socket。
    pub udp_hop: Option<crate::quinn_migrate::UdpHopSettings>,
    /// `finalmask.udp` 的包级层（salamander / sudoku / header-custom），链序正序 = 内→外。
    pub udp_layers: Vec<crate::finalmask_udp::UdpLayer>,
    /// `finalmask.quicParams` 落成的 quinn 控制器计划。
    pub cc: crate::quic_cc::CcPlan,
    /// 客户端侧的 `finalmask.filter`（官方同样包 `PacketConn`：丢掉来自被拒来源的包）。
    pub filter: Option<std::sync::Arc<crate::maskfilter::MaskFilter>>,
    /// 同一份 `finalmask.quicParams`：窗口/空闲超时/keep-alive 还在用。
    pub quic: Option<crate::config::QuicParams>,
    /// 出站 `sendThrough`：QUIC endpoint 的本地绑定地址。
    pub via: Option<std::net::IpAddr>,
}

impl HysteriaSettings {
    /// 官方 `HysteriaClientConfig.Build`：`version` 必须等于 2；`address`/`port` 必填；
    /// 鉴权串来自 `streamSettings.hysteriaSettings.auth`。
    pub fn from_out(
        st: &crate::config::OutSettings,
        ss: Option<&crate::config::StreamSettings>,
    ) -> Result<Self, String> {
        if st.version.unwrap_or(0) != 2 {
            return Err("version != 2".to_string());
        }
        // 官方 `HysteriaClientConfig.Build` 只校验 version；address/port 缺失要等到
        // `core.New` 建 client 时才报 `no target server found`，`-test` 仍是 OK。
        let address = st
            .address
            .as_ref()
            .and_then(|a| a.text())
            .unwrap_or_default();
        let port = st.port.unwrap_or(0);
        let hy = ss.and_then(|s| s.hysteria_settings.as_ref());
        let auth = hy
            .and_then(|h| h.auth.clone())
            .or_else(|| ss.and_then(|s| s.tls_settings.as_ref()).and(None))
            .unwrap_or_default();
        let tls = ss.and_then(|s| s.tls_settings.as_ref());
        let server_name = tls
            .and_then(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| address.clone());
        let policy = match tls {
            Some(t) => crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))?,
            None => crate::peer_verify::TlsClientPolicy::default(),
        };
        let alpn = tls.map(|t| t.alpn.clone()).unwrap_or_default();
        let udp_hop = ss.and_then(|s| s.finalmask.as_ref()).and_then(|fm| {
            crate::quinn_migrate::from_mask_chain(&fm.udp)
                .ok()
                .flatten()
        });
        // 非法 udphop 在 `validate_config` 的 finalmask 校验里按官方链报错，这里只取合法值。
        let udp_layers = ss
            .and_then(|s| s.finalmask.as_ref())
            .map(|fm| crate::finalmask_udp::layers_from_chain(&fm.udp))
            .transpose()?
            .unwrap_or_default();
        let filter = crate::maskfilter::from_stream_settings(ss, false)?.map(std::sync::Arc::new);
        let quic = ss
            .and_then(|s| s.finalmask.as_ref())
            .and_then(|fm| fm.quic_params.as_ref())
            .cloned();
        let cc = crate::quic_cc::plan(quic.as_ref())?;
        Ok(HysteriaSettings {
            address,
            port,
            auth,
            server_name,
            alpn,
            policy,
            udp_hop,
            udp_layers,
            cc,
            filter,
            quic,
            via: None,
        })
    }
}

// ------------------------------------------------------------------ 出站

pub struct HysteriaOutbound {
    cfg: HysteriaSettings,
    inner: tokio::sync::Mutex<Option<Conn>>,
    /// 是否已经成功拨过一次 QUIC（官方 `dialing to udp:` 只在新拨号时打一行）。
    dialed: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for HysteriaOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HysteriaOutbound({}:{})",
            self.cfg.address, self.cfg.port
        )
    }
}

/// h3 的客户端对象必须活到连接结束：`Connection` 一 drop 就会触发关闭，
/// 表现为「鉴权成功、立刻开流就 connection lost」。这里用 `Box<dyn Any>` 兜住
/// 具体泛型类型，只负责延长生命周期。
struct H3KeepAlive {
    _send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

struct Conn {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _h3: Option<Box<H3KeepAlive>>,
    udp_enabled: bool,
    routes: UdpRoutes,
    next_udp: Arc<std::sync::atomic::AtomicU32>,
}

type UdpRoutes =
    Arc<tokio::sync::Mutex<std::collections::HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>>>>;

impl HysteriaOutbound {
    pub fn new(cfg: HysteriaSettings) -> Result<Arc<Self>, String> {
        // TLS 参数在建期就校验（照官方 Build 期语义），真正握手留到首包。
        client_tls(&cfg.server_name, &cfg.policy, &cfg.alpn).map_err(|e| e.to_string())?;
        Ok(Arc::new(HysteriaOutbound {
            cfg,
            inner: tokio::sync::Mutex::new(None),
            dialed: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    pub fn auth(&self) -> &str {
        &self.cfg.auth
    }

    /// 出站服务器 `host:port`（官方日志里 `via TCP:<server>` 的形态）。
    pub fn server(&self) -> String {
        crate::sockopt::join_host_port(&self.cfg.address, self.cfg.port)
    }

    /// 是否已成功拨过 QUIC；调用方据此决定要不要打官方那条 `dialing to udp:`。
    pub fn dialed_once(&self) -> bool {
        self.dialed.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn ensure(&self) -> io::Result<()> {
        let mut slot = self.inner.lock().await;
        if let Some(c) = slot.as_ref() {
            if c.conn.close_reason().is_none() {
                return Ok(());
            }
            *slot = None;
        }
        let c = self.dial_and_auth().await?;
        *slot = Some(c);
        Ok(())
    }

    async fn dial_and_auth(&self) -> io::Result<Conn> {
        let hp = crate::sockopt::join_host_port(&self.cfg.address, self.cfg.port);
        let addr: std::net::SocketAddr = hp
            .parse()
            .or_else(|_| {
                std::net::ToSocketAddrs::to_socket_addrs(&hp)
                    .map(|mut it| it.next().unwrap_or_else(|| "0.0.0.0:0".parse().unwrap()))
            })
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("hysteria address: {e}"),
                )
            })?;

        // `sendThrough`：固定源地址就绑它，否则按目标族绑通配地址。
        let bind = match self.cfg.via {
            Some(ip) => std::net::SocketAddr::new(ip, 0),
            None => crate::send_through::wildcard_for(addr),
        };
        // 底层 socket：udphop 时是可迁移 socket，否则是普通 UDP socket。
        let raw: Arc<dyn quinn::AsyncUdpSocket> = match self.cfg.udp_hop.clone() {
            Some(hop) => {
                let ctl = crate::quinn_migrate::prepare(&hop, addr, self.cfg.via)
                    .map_err(|e| io::Error::other(format!("udphop: {e}")))?;
                let sock = ctl.sock.clone();
                ctl.spawn();
                sock
            }
            None => crate::finalmask_udp::PlainUdpSocket::bind(bind)?,
        };
        // `finalmask.udp` 各层：链序正序 = 内→外（第一项最先包、最后一项最外层）。
        // `xicmp` 客户端需要目标 IP（`ips` 为空时用它），并区分「目标还是域名」。
        let dest = crate::finalmask_udp::WrapDest {
            ip: Some(addr.ip()),
            is_domain: self.cfg.address.parse::<std::net::IpAddr>().is_err(),
        };
        let raw: Arc<dyn quinn::AsyncUdpSocket> =
            crate::finalmask_udp::wrap_layers(raw, &self.cfg.udp_layers, true, dest)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
        let raw = match self.cfg.filter.clone() {
            Some(f) => {
                crate::udp_filter::FilteredSocket::new(raw, f) as Arc<dyn quinn::AsyncUdpSocket>
            }
            None => raw,
        };
        // 官方默认开 `ChromeParrot`（`disableChromeParrot` 未置位时）：客户端源 CID 全部零长度。
        let mut endpoint_config = quinn::EndpointConfig::default();
        crate::quic_params::apply_chrome_parrot(self.cfg.quic.as_ref(), &mut endpoint_config);
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            raw,
            Arc::new(quinn::TokioRuntime),
        )?;
        let tls = client_tls(&self.cfg.server_name, &self.cfg.policy, &self.cfg.alpn)?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hysteria quic tls: {e}"),
            )
        })?;
        let mut transport = quinn::TransportConfig::default();
        // 官方客户端是 quic-go 缺省 100；`quicParams.maxIncomingStreams` 给了 ≥8 时以配置为准。
        let max_in = crate::quic_params::max_incoming_streams(self.cfg.quic.as_ref(), 100);
        transport
            .max_concurrent_bidi_streams((max_in as u32).into())
            .datagram_receive_buffer_size(Some(1 << 20))
            .datagram_send_buffer_size(1 << 20);
        // 官方 `quicParams` 的窗口/空闲超时/keep-alive（缺省 8 MiB / 20 MiB / 30s）。
        // quinn 的窗口是固定值，取官方 `Max*` 作为上限近似，见 KNOWN-DIFF #44。
        crate::quic_params::apply(self.cfg.quic.as_ref(), &mut transport);
        // 官方给 `quic.Transport{DisableGSO}`（发送端批量发送）；quinn 的等价开关在
        // `TransportConfig::enable_segmentation_offload` 上，语义一致（关掉后每包一次 write）。
        if self
            .cfg
            .quic
            .as_ref()
            .and_then(|q| q.disable_gso)
            .unwrap_or(false)
        {
            transport.enable_segmentation_offload(false);
        }
        // 握手期的初始 CC 用本地 `brutalUp/Down`（官方握手期也是默认 CC）；
        // 官方在鉴权通过后按对端 `Hysteria-CC-RX` 重定，见下方 `plan_with_peer` +
        // `set_congestion_controller_factory`（本地补丁 quinn）。
        transport.congestion_controller_factory(self.cfg.cc.factory());
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
        client_cfg.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(addr, &self.cfg.server_name)
            .map_err(|e| io::Error::other(format!("hysteria connect: {e}")))?;
        let conn = tokio::time::timeout(Duration::from_secs(10), connecting)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hysteria QUIC 握手超时"))?
            // 官方 TLS 策略失败（如 pinnedPeerCertSha256 不匹配）在 proxy/hysteria 是
            // `failed to find an available destination > INTERNAL_ERROR (local):
            // transport/internet/tls: peer cert is unrecognized (against pinnedPeerCertSha256)`
            // （批次 459 取证）；quinn 把策略错误包在握手错误里，这里拆出来还原官方链。
            .map_err(|e| {
                let text = e.to_string();
                if let Some(pos) = text.find("tls: failed to verify certificate:") {
                    // 官方：`failed to find an available destination > INTERNAL_ERROR (local): <TLS 文案>`。
                    let inner = &text[pos..];
                    return io::Error::other(format!(
                        "failed to find an available destination > INTERNAL_ERROR (local): {inner}"
                    ));
                }
                if text.contains("peer cert is unrecognized (against pinnedPeerCertSha256)") {
                    io::Error::other(
                        "failed to find an available destination > INTERNAL_ERROR (local): \
transport/internet/tls: peer cert is unrecognized (against pinnedPeerCertSha256)",
                    )
                } else {
                    io::Error::other(format!("hysteria QUIC: {e}"))
                }
            })?;
        // 官方 `transport/internet/hysteria/dialer.go:201`：`errors.LogDebug(ctx, "ECHAccepted ", conn.ConnectionState().TLS.ECHAccepted)`。
        // rxray 的客户端 TLS 不带 ECH，取值恒为 false（逐字对齐官方文案与空格）。
        crate::log_line(
            crate::LogLevel::Debug,
            "transport/internet/hysteria: ECHAccepted false",
        );
        self.dialed
            .store(true, std::sync::atomic::Ordering::Relaxed);

        // ---- HTTP/3 鉴权
        let routes: UdpRoutes = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        let padding = rand_padding(256, 2048);
        // 默认走 `h3` crate 客户端（与官方 quic-go 同口径：只用静态表）。
        // `RXRAY_H3_DYNAMIC_TABLE=1` 时改走 h3_min 的**动态表**编码路径，用于
        // 验证对端（rxray 服务端）的 QPACK 动态表解码——官方客户端不会触发这条路径。
        let dyn_probe = std::env::var("RXRAY_H3_DYNAMIC_TABLE").is_ok();
        let (status, udp_header, cc_rx, h3_keep) = if dyn_probe {
            let fields = vec![
                (":method".to_string(), "POST".to_string()),
                (":scheme".to_string(), "https".to_string()),
                (":path".to_string(), URL_PATH.to_string()),
                (":authority".to_string(), URL_HOST.to_string()),
                (HEADER_AUTH.to_string(), self.cfg.auth.clone()),
                (
                    HEADER_CC_RX.to_string(),
                    self.cfg.cc.down_bytes_per_second().to_string(),
                ),
                (HEADER_PADDING.to_string(), padding),
            ];
            let resp = crate::h3_min::request_dynamic(&conn, &fields).await?;
            let udp = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(HEADER_UDP))
                .map(|(_, v)| v.clone());
            // 官方 `dialer.go:204`：服务端在鉴权响应里回自己的 `BrutalDown`。
            let cc_rx = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(HEADER_CC_RX))
                .and_then(|(_, v)| v.trim().parse::<u64>().ok());
            (resp.status, udp, cc_rx, None)
        } else {
            let h3conn_obj = h3_quinn::Connection::new(conn.clone());
            let (mut driver, mut send_request) = h3::client::new(h3conn_obj)
                .await
                .map_err(|e| io::Error::other(format!("hysteria h3: {e}")))?;
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(format!("https://{URL_HOST}{URL_PATH}"))
                .header(HEADER_AUTH, &self.cfg.auth)
                .header(
                    HEADER_CC_RX,
                    self.cfg.cc.down_bytes_per_second().to_string(),
                )
                .header(HEADER_PADDING, &padding)
                .body(())
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("hysteria request: {e}"),
                    )
                })?;
            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|e| io::Error::other(format!("hysteria auth send: {e}")))?;
            let resp = stream
                .recv_response()
                .await
                .map_err(|e| io::Error::other(format!("hysteria auth recv: {e}")))?;
            let status = resp.status().as_u16();
            let udp = resp
                .headers()
                .get(HEADER_UDP)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string());
            let cc_rx = resp
                .headers()
                .get(HEADER_CC_RX)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            (status, udp, cc_rx, Some(send_request))
        };
        if status != STATUS_AUTH_OK {
            conn.close(0x101u32.into(), b"auth failed");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                // 官方 `proxy/hysteria` 把鉴权失败归到「找不到可用目的地」，内层是
                // `transport/internet/hysteria: auth failed code <status>`（批次 458 取证）。
                format!("failed to find an available destination > transport/internet/hysteria: auth failed code {status}"),
            ));
        }
        // 官方 `dialer.go:206-216`：鉴权后才定最终 CC —— 对端 `BrutalDown` 参与
        // `min(BrutalUp, 对端 down)`。quinn 侧用本地补丁的
        // `Connection::set_congestion_controller_factory` 在同一连接上重建控制器。
        let effective = crate::quic_cc::plan_with_peer(self.cfg.quic.as_ref(), cc_rx.unwrap_or(0))
            .unwrap_or_else(|_| self.cfg.cc.clone());
        if effective != self.cfg.cc {
            conn.set_congestion_controller_factory(effective.factory());
            // 官方 26.11.9 不打印 CC 切换（批次 436 实测），但 `testenv/hysteria_cc_rx.py`
            // 用它核对「按对端 Hysteria-CC-RX 重定」的内部行为，因此保留为 rxray 内部的 Debug
            // 行（不进 Info，不影响与官方逐行比对）。
            crate::log_line(
                crate::LogLevel::Debug,
                &format!(
                    "hysteria: cc switch {} -> {} (Hysteria-CC-RX: {})",
                    self.cfg.cc.describe(),
                    effective.describe(),
                    cc_rx.unwrap_or(0)
                ),
            );
        }
        let udp_enabled = udp_header
            .as_deref()
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if udp_enabled {
            // 整个连接只有一个 datagram 读取方：按 sessionID 分发给各 UDP 会话。
            let routes = Arc::clone(&routes);
            let rconn = conn.clone();
            tokio::spawn(async move {
                loop {
                    let d = match rconn.read_datagram().await {
                        Ok(d) => d,
                        Err(_) => break,
                    };
                    if d.len() < 4 {
                        continue;
                    }
                    let id = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
                    let tx = {
                        let g = routes.lock().await;
                        g.get(&id).cloned()
                    };
                    if let Some(tx) = tx {
                        let _ = tx.try_send(d[4..].to_vec());
                    }
                }
            });
        }

        Ok(Conn {
            _endpoint: endpoint,
            conn,
            _h3: h3_keep.map(|send_request| {
                Box::new(H3KeepAlive {
                    _send: send_request,
                })
            }),
            udp_enabled,
            routes,
            next_udp: Arc::new(std::sync::atomic::AtomicU32::new(1)),
        })
    }

    /// 开一条 TCP 隧道：写 `FrameTypeTCPRequest` + 请求帧，等应答帧，然后返回裸双向流。
    pub async fn connect_tcp(&self, host: &str, port: u16) -> io::Result<HystStream> {
        self.ensure().await?;
        let conn = {
            let slot = self.inner.lock().await;
            slot.as_ref()
                .map(|c| c.conn.clone())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "hysteria 连接未建立"))?
        };
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(format!("hysteria open stream: {e}")))?;
        let addr = format!("{host}:{port}");
        let padding = rand_padding(64, 512);
        let mut head = Vec::new();
        varint_put(&mut head, FRAME_TCP_REQUEST);
        head.extend_from_slice(&encode_tcp_request(&addr, &padding));
        send.write_all(&head).await.map_err(|e| {
            io::Error::new(io::ErrorKind::BrokenPipe, format!("hysteria write: {e}"))
        })?;
        send.flush().await.ok();

        let (ok, msg) = read_tcp_response(&mut recv).await?;
        if !ok {
            return Err(io::Error::other(format!(
                "hysteria 服务端拒绝 {addr}: {msg}"
            )));
        }
        Ok(HystStream {
            send,
            recv,
            pending_first: false,
            _keep: None,
        })
    }

    /// transport 层裸流：官方 `client.tcp()` 只 `OpenStream()`，首块写入时由 `interConn.Write`
    /// 拼上 `FrameTypeTCPRequest` 前缀；服务端 `StreamDispatcher` 读掉该前缀后把流交给上层协议。
    pub async fn connect_plain(self: &Arc<Self>) -> io::Result<HystStream> {
        self.ensure().await?;
        let conn = {
            let slot = self.inner.lock().await;
            slot.as_ref()
                .map(|c| c.conn.clone())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "hysteria 连接未建立"))?
        };
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(format!("hysteria open stream: {e}")))?;
        Ok(HystStream {
            send,
            recv,
            pending_first: true,
            _keep: Some(Arc::clone(self)),
        })
    }

    /// 开一个 UDP 会话：每个会话一个 32 位 id，数据以 QUIC datagram 收发。
    pub async fn connect_udp(&self, addr: &str) -> io::Result<HystUdp> {
        self.ensure().await?;
        let (conn, id, rx) = {
            let slot = self.inner.lock().await;
            let c = slot.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "hysteria 连接未建立")
            })?;
            if !c.udp_enabled {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "hysteria 服务端未开启 UDP（Hysteria-UDP: false）",
                ));
            }
            let id = c
                .next_udp
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            c.routes.lock().await.insert(id, tx);
            (c.conn.clone(), id, rx)
        };
        Ok(HystUdp {
            conn,
            id,
            addr: addr.to_string(),
            rx,
            df: Defragger::default(),
            routes: {
                let slot = self.inner.lock().await;
                slot.as_ref().map(|c| Arc::clone(&c.routes)).unwrap()
            },
        })
    }

    pub async fn close(&self) {
        if let Some(c) = self.inner.lock().await.take() {
            c.conn.close(0x100u32.into(), b"");
        }
    }
}

/// 一个 hysteria UDP 会话（一个目标地址对应一个 session id）。
pub struct HystUdp {
    conn: quinn::Connection,
    id: u32,
    addr: String,
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    df: Defragger,
    routes: UdpRoutes,
}

/// 官方 `hysteria.MaxDatagramFrameSize`：单个 QUIC datagram 的帧上限。
const MAX_DATAGRAM_FRAME_SIZE: usize = 1200;

/// 官方 `proxy/hysteria.Defragger`：同一时刻只保留一个 PacketID 的分片状态；
/// 新 PacketID / FragCount 变化即丢弃旧状态，重复 FragID 忽略，到齐后按序拼装。
#[derive(Debug, Default)]
pub struct Defragger {
    pkt_id: u16,
    frags: Vec<Option<(String, Vec<u8>)>>,
    count: u8,
    size: usize,
}

impl Defragger {
    /// 喂入一条消息；返回 `Some` 表示这一包已经完整（不分片消息原样返回）。
    pub fn feed(
        &mut self,
        pkt_id: u16,
        frag_id: u8,
        frag_count: u8,
        addr: String,
        data: Vec<u8>,
    ) -> Option<(String, Vec<u8>)> {
        if frag_count <= 1 {
            return Some((addr, data));
        }
        if frag_id >= frag_count {
            return None;
        }
        let fcount = frag_count as usize;
        if pkt_id != self.pkt_id || fcount != self.frags.len() {
            self.pkt_id = pkt_id;
            self.frags = (0..fcount).map(|_| None).collect();
            self.frags[frag_id as usize] = Some((addr, data));
            self.count = 1;
            self.size = 0;
            for (_, d) in self.frags.iter().flatten() {
                self.size += d.len();
            }
        } else if self.frags[frag_id as usize].is_none() {
            self.frags[frag_id as usize] = Some((addr, data));
            self.count += 1;
            self.size = self.frags.iter().flatten().map(|(_, d)| d.len()).sum();
            if self.count as usize == self.frags.len() {
                let mut out = Vec::with_capacity(self.size);
                let mut addr_out = String::new();
                for (a, d) in self.frags.iter().flatten() {
                    addr_out = a.clone();
                    out.extend_from_slice(d);
                }
                self.frags.clear();
                self.count = 0;
                self.size = 0;
                self.pkt_id = 0;
                return Some((addr_out, out));
            }
        }
        None
    }
}

impl HystUdp {
    fn header_size(&self) -> usize {
        // sessionID(4) + packetID(2) + fragID(1) + fragCount(1) + varint(addrLen) + addr
        4 + 4 + varint_len(self.addr.len() as u64) + self.addr.len()
    }

    fn build(&self, packet_id: u16, frag_id: u8, frag_count: u8, data: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(data.len() + self.addr.len() + 16);
        msg.extend_from_slice(&self.id.to_be_bytes());
        msg.extend_from_slice(&packet_id.to_be_bytes());
        msg.push(frag_id);
        msg.push(frag_count);
        varint_put(&mut msg, self.addr.len() as u64);
        msg.extend_from_slice(self.addr.as_bytes());
        msg.extend_from_slice(data);
        msg
    }

    fn send_raw(&self, msg: Vec<u8>) -> io::Result<()> {
        self.conn
            .send_datagram(Bytes::from(msg))
            .map_err(|e| io::Error::other(format!("hysteria datagram: {e}")))
    }

    /// 官方 `UDPWriter.WriteMultiBuffer`：先按不分片发；遇到 datagram 超限再用
    /// `FragUDPMessage` 的切片规则重发（PacketID 随机非零，FragID 0..n-1）。
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self.send_raw(self.build(0, 0, 1, data)) {
            Ok(()) => return Ok(()),
            Err(e) if e.to_string().contains("too large") => {}
            Err(e) => return Err(e),
        }
        let max_payload = MAX_DATAGRAM_FRAME_SIZE.saturating_sub(self.header_size());
        if max_payload == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hysteria UDP 头超过帧上限",
            ));
        }
        let frag_count = data.len().div_ceil(max_payload);
        if frag_count > u8::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hysteria UDP 分片过多",
            ));
        }
        let packet_id = {
            use rand::Rng;
            rand::thread_rng().gen_range(1..=u16::MAX)
        };
        for (i, chunk) in data.chunks(max_payload).enumerate() {
            self.send_raw(self.build(packet_id, i as u8, frag_count as u8, chunk))?;
        }
        Ok(())
    }

    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let raw = match self.rx.recv().await {
                Some(v) => v,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "hysteria UDP 会话已关闭",
                    ))
                }
            };
            let Some((packet_id, frag_id, frag_count, addr, data)) = decode_udp_message(&raw)
            else {
                continue;
            };
            // 官方 `UDPReader`：先 `ParseUDPMessage`，再 `Defragger.Feed`；不完整的包丢弃。
            let Some((addr, data)) = self.df.feed(packet_id, frag_id, frag_count, addr, data)
            else {
                continue;
            };
            if addr != self.addr {
                continue;
            }
            return Ok(data);
        }
    }

    pub async fn close(&mut self) {
        self.routes.lock().await.remove(&self.id);
    }
}

/// 解出 `packetID | FragID | FragCount | addrLen varint | addr | data`（不含前 4 字节 sessionID）。
pub fn decode_udp_message(buf: &[u8]) -> Option<(u16, u8, u8, String, Vec<u8>)> {
    if buf.len() < 4 {
        return None;
    }
    let packet_id = u16::from_be_bytes([buf[0], buf[1]]);
    let frag_id = buf[2];
    let frag_count = buf[3];
    let (addr_len, used) = varint_read(&buf[4..])?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return None;
    }
    let start = 4 + used;
    let end = start + addr_len as usize;
    if buf.len() <= end {
        return None;
    }
    let addr = String::from_utf8_lossy(&buf[start..end]).to_string();
    Some((packet_id, frag_id, frag_count, addr, buf[end..].to_vec()))
}

/// 一条 hysteria TCP 隧道，直接当 `AsyncRead + AsyncWrite` 用。
pub struct HystStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// 持有出站对象：`HysteriaOutbound` drop 会关掉整条 QUIC 连接，
    /// 而 transport 层只在建连处临时持有它，必须由流自己续命。
    _keep: Option<Arc<HysteriaOutbound>>,
    /// 官方 `interConn` 语义：客户端首块写入前先拼 `FrameTypeTCPRequest`（无地址帧）。
    /// 只有 `connect_plain()`（transport 层裸流）会置 true。
    pending_first: bool,
}

impl AsyncRead for HystStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for HystStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.pending_first {
            let mut prefix = Vec::with_capacity(2);
            varint_put(&mut prefix, FRAME_TCP_REQUEST);
            match tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.send), cx, &prefix)
            {
                std::task::Poll::Ready(Ok(_)) => {
                    self.pending_first = false;
                }
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.send), cx)
    }
}

/// h3 用到的 `Bytes` 载荷类型（保持签名显式，便于后续 UDP datagram 复用）。
pub type Payload = Bytes;

#[cfg(test)]
mod defrag_tests {
    use super::*;

    #[test]
    fn unfragmented_passes_through() {
        let mut d = Defragger::default();
        let (addr, data) = d
            .feed(0, 0, 1, "1.2.3.4:53".into(), b"one".to_vec())
            .unwrap();
        assert_eq!(addr, "1.2.3.4:53");
        assert_eq!(data, b"one".to_vec());
    }

    #[test]
    fn out_of_order_fragments_assemble() {
        let mut d = Defragger::default();
        assert!(d.feed(7, 1, 2, "a:1".into(), b"world".to_vec()).is_none());
        let (addr, data) = d.feed(7, 0, 2, "a:1".into(), b"hello ".to_vec()).unwrap();
        assert_eq!(addr, "a:1");
        assert_eq!(data, b"hello world".to_vec());
    }

    #[test]
    fn duplicate_fragment_is_ignored() {
        let mut d = Defragger::default();
        assert!(d.feed(8, 0, 3, "a:1".into(), b"aa".to_vec()).is_none());
        // 同一个 FragID 再来一次不算收齐
        assert!(d.feed(8, 0, 3, "a:1".into(), b"aa".to_vec()).is_none());
        assert!(d.feed(8, 1, 3, "a:1".into(), b"bb".to_vec()).is_none());
        let (_, data) = d.feed(8, 2, 3, "a:1".into(), b"cc".to_vec()).unwrap();
        assert_eq!(data, b"aabbcc".to_vec());
    }

    #[test]
    fn new_packet_id_discards_state() {
        let mut d = Defragger::default();
        assert!(d.feed(9, 0, 2, "a:1".into(), b"aa".to_vec()).is_none());
        // 换了 PacketID，旧状态丢弃；剩下一片不完整
        assert!(d.feed(10, 1, 2, "a:1".into(), b"bb".to_vec()).is_none());
        assert!(d.feed(10, 0, 2, "a:1".into(), b"aa".to_vec()).is_some());
    }

    #[test]
    fn bad_frag_id_is_dropped() {
        let mut d = Defragger::default();
        assert!(d.feed(11, 3, 2, "a:1".into(), b"aa".to_vec()).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_all_sizes() {
        for v in [
            0u64,
            1,
            63,
            64,
            16383,
            16384,
            1073741823,
            1073741824,
            1 << 40,
        ] {
            let mut buf = Vec::new();
            let n = varint_put(&mut buf, v);
            assert_eq!(n, varint_len(v));
            assert_eq!(varint_read(&buf), Some((v, n)));
        }
    }

    #[test]
    fn udp_message_roundtrip() {
        // 客户端编码：sessionID | packetID(2) | FragID | FragCount | addrLen varint | addr | data
        let mut buf = Vec::new();
        buf.extend_from_slice(&7u32.to_be_bytes());
        buf.extend_from_slice(&3u16.to_be_bytes());
        buf.push(0);
        buf.push(1);
        buf.push(10); // "1.2.3.4:53" 长度
        buf.extend_from_slice(b"1.2.3.4:53");
        buf.extend_from_slice(b"q");
        let body = &buf[4..];
        let (pid, fid, fcnt, addr, data) = decode_udp_message(body).unwrap();
        assert_eq!(pid, 3);
        assert_eq!(fid, 0);
        assert_eq!(fcnt, 1);
        assert_eq!(addr, "1.2.3.4:53");
        assert_eq!(data, b"q");
    }

    #[test]
    fn udp_message_rejects_truncated_and_zero_addr() {
        assert!(decode_udp_message(&[0, 1, 0, 1]).is_none());
        let mut buf = vec![0u8, 1, 0, 1, 0];
        buf.extend_from_slice(b"x");
        assert!(decode_udp_message(&buf).is_none());
    }

    #[test]
    fn tcp_request_matches_official_layout() {
        let pad = "xy";
        let mut expect = Vec::new();
        expect.extend_from_slice(&[9u8]);
        expect.extend_from_slice(b"1.2.3.4:9");
        expect.extend_from_slice(&[2u8]);
        expect.extend_from_slice(b"xy");
        let got = encode_tcp_request("1.2.3.4:9", pad);
        assert_eq!(got, expect);
        let (addr, used) = decode_tcp_request(&got).unwrap();
        assert_eq!(addr, "1.2.3.4:9");
        assert_eq!(used, got.len());
    }

    #[test]
    fn tcp_request_rejects_oversized_padding() {
        let mut buf = Vec::new();
        varint_put(&mut buf, 3);
        buf.extend_from_slice(b"a:1");
        varint_put(&mut buf, MAX_PADDING_LENGTH + 1);
        assert!(decode_tcp_request(&buf).is_err());
    }

    #[test]
    fn tcp_response_layout() {
        let got = encode_tcp_response(true, "", "zz");
        assert_eq!(&got[..1], &[0]);
        assert_eq!(got[1], 0); // msgLen=0
        assert_eq!(got[2], 2); // padLen
        assert_eq!(&got[3..], b"zz");
    }

    #[test]
    fn padding_charset_and_range() {
        for _ in 0..64 {
            let p = rand_padding(64, 512);
            assert!(p.len() >= 64 && p.len() < 512);
            assert!(p.bytes().all(|b| b.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn hysteria_settings_validation_matches_official() {
        use crate::config::HysteriaStreamSettings;
        let hy = HysteriaStreamSettings {
            version: Some(1),
            ..Default::default()
        };
        assert_eq!(hy.validate().unwrap_err(), "version != 2");
        let hy = HysteriaStreamSettings {
            version: None,
            ..Default::default()
        };
        assert_eq!(hy.validate().unwrap_err(), "version != 2");
        let hy = HysteriaStreamSettings {
            version: Some(2),
            udp_idle_timeout: Some(1),
            ..Default::default()
        };
        assert_eq!(
            hy.validate().unwrap_err(),
            "UdpIdleTimeout must be between 2 and 600"
        );
        let hy = HysteriaStreamSettings {
            version: Some(2),
            udp_idle_timeout: Some(601),
            ..Default::default()
        };
        assert_eq!(
            hy.validate().unwrap_err(),
            "UdpIdleTimeout must be between 2 and 600"
        );
        for t in [0i64, 2, 600] {
            let hy = HysteriaStreamSettings {
                version: Some(2),
                udp_idle_timeout: Some(t),
                ..Default::default()
            };
            assert!(
                hy.validate().is_ok(),
                "udpIdleTimeout {t} should be accepted"
            );
        }
    }

    #[test]
    fn settings_require_version_2() {
        let st = crate::config::OutSettings {
            version: Some(1),
            ..Default::default()
        };
        assert!(HysteriaSettings::from_out(&st, None).is_err());
    }
}
