//! `finalmask.udp` 的 `salamander`：每个 UDP 包前置 8 字节随机 salt，载荷与
//! `BLAKE2b-256(PSK || salt)` 的循环密钥流异或（官方 `finalmask/salamander`）。
//!
//! gecko（`packetSize` > 0，分片 + 重组）见批次33；`sudoku` 的 UDP 外观变换见批次34。

use crate::util::lockok::LockOk;
use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use blake2::{
    digest::{consts::U32, Digest},
    Blake2b,
};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use crate::mkcp_legacy::MkcpLegacySocket;

const SALT_LEN: usize = 8;
const KEY_LEN: usize = 32;
/// 官方 `smPSKMinLen`。
const PSK_MIN: usize = 4;

/// 官方 `SalamanderObfuscator`。
pub struct Salamander {
    psk: Vec<u8>,
}

impl Salamander {
    pub fn new(password: &[u8]) -> io::Result<Self> {
        if password.len() < PSK_MIN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("PSK must be at least {PSK_MIN} bytes"),
            ));
        }
        Ok(Self {
            psk: password.to_vec(),
        })
    }

    fn key(&self, salt: &[u8]) -> [u8; KEY_LEN] {
        let mut h = Blake2b::<U32>::new();
        h.update(&self.psk);
        h.update(salt);
        let out = h.finalize();
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(&out);
        k
    }

    /// `out` 需比 `in` 多 `SALT_LEN` 字节。
    pub fn obfuscate(&self, data: &[u8], out: &mut [u8]) {
        use rand::RngCore as _;
        rand::rngs::OsRng.fill_bytes(&mut out[..SALT_LEN]);
        let key = {
            let salt: [u8; SALT_LEN] = out[..SALT_LEN].try_into().unwrap();
            self.key(&salt)
        };
        for (i, b) in data.iter().enumerate() {
            out[i + SALT_LEN] = *b ^ key[i % KEY_LEN];
        }
    }

    /// `in` 至少 `SALT_LEN+1` 字节；返回解出的长度。
    pub fn deobfuscate(&self, data: &[u8], out: &mut [u8]) -> usize {
        if data.len() <= SALT_LEN {
            return 0;
        }
        let salt: [u8; SALT_LEN] = data[..SALT_LEN].try_into().unwrap();
        let key = self.key(&salt);
        let body = &data[SALT_LEN..];
        for (i, b) in body.iter().enumerate() {
            out[i] = *b ^ key[i % KEY_LEN];
        }
        body.len()
    }
}
/// 官方 `Salamander.Build`：`packetSize.to > 0` 走 gecko，其余只带 password。
#[derive(Debug, Clone)]
pub struct SalamanderMask {
    pub password: String,
    /// `packetSize` 命中 gecko 分支时的 `(From, To)`（分片 + 重组）。
    pub gecko: Option<(u16, u16)>,
}

impl SalamanderMask {
    pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<Self, String> {
        let password = settings
            .and_then(|s| s.get("password"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let (from, to) = match settings.and_then(|s| s.get("packetSize")) {
            None | Some(serde_json::Value::Null) => (0i64, 0i64),
            Some(v) => int32_range(v)?,
        };
        // 官方 `Salamander.Build`：`To > 0` 走 gecko（`packetSize` 分片重组）。
        if to > 0 {
            if from <= 0 || to > 2048 {
                return Err("gecko: invalid min/max packet size".to_string());
            }
            return Ok(Self {
                password,
                gecko: Some((from as u16, to as u16)),
            });
        }
        Ok(Self {
            password,
            gecko: None,
        })
    }
}
/// 官方 `Int32Range.UnmarshalJSON` + `ensureOrder`：字符串 `"1-2"`/`"1"`/`""` 或整数，
/// 其余（对象、数组、小数、超 i32）一律 `Invalid integer range`。
pub(crate) fn int32_range(v: &serde_json::Value) -> Result<(i64, i64), String> {
    const BAD: &str =
        "Invalid integer range, expected either string of form \"1-2\" or plain integer.";
    let bad = || BAD.to_string();
    let (left, right) = if let Some(s) = v.as_str() {
        parse_range_string(s).ok_or_else(bad)?
    } else if let Some(n) = v.as_i64() {
        if n > i32::MAX as i64 || n < i32::MIN as i64 {
            return Err(bad());
        }
        (n, n)
    } else {
        return Err(bad());
    };
    Ok((left.min(right), left.max(right)))
}

/// 官方 `ParseRangeString`：整串整数、空串、`"a-b"`、负数 `"-a-b"` / `"-a--b"`。
pub(crate) fn parse_range_string(s: &str) -> Option<(i64, i64)> {
    if let Ok(v) = s.parse::<i64>() {
        return Some((v, v));
    }
    if s.is_empty() {
        return Some((0, 0));
    }
    let pair: Option<(String, String)> = if s.starts_with('-') {
        // 官方 `splitFromSecondDash`：`-114-514` → ["-114","514"]，
        // `-1919--810` → ["-1919","-810"]；不足三段则视作无法解析。
        let parts: Vec<&str> = s.splitn(3, '-').collect();
        if parts.len() < 3 {
            None
        } else {
            Some((format!("{}-{}", parts[0], parts[1]), parts[2].to_string()))
        }
    } else {
        s.split_once('-')
            .map(|(a, b)| (a.to_string(), b.to_string()))
    };
    let (a, b) = pair?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// 裸 UDP socket 的 `AsyncUdpSocket` 适配（quinn 0.11 只为自家类型实现该 trait，
/// `Endpoint::client` 之外想自定义包装时得自己提供底层 socket）。
pub struct PlainUdpSocket {
    io: tokio::net::UdpSocket,
    state: quinn::udp::UdpSocketState,
}

impl PlainUdpSocket {
    pub fn bind(local: SocketAddr) -> io::Result<Arc<Self>> {
        Self::bind_with_opts(local, &crate::config::Sockopt::default())
    }

    /// 按 `streamSettings.sockopt` 建 socket（`mark` / `interface`）。
    /// 官方 `internet.DialSystem / ListenSystemPacket` 对 udp 同样走 `SocketSettings` 的 `Control`。
    pub fn bind_with_opts(
        local: SocketAddr,
        opts: &crate::config::Sockopt,
    ) -> io::Result<Arc<Self>> {
        Self::bind_with_opts_via(local, opts, None)
    }

    /// 入站语义：官方 `ListenSystemPacket` 的 listener 会吃 `sockopt.v6only`（先设再 bind），
    /// 出站不设。masque h3 入站用这个入口。
    pub fn bind_with_opts_inbound(
        local: SocketAddr,
        opts: &crate::config::Sockopt,
    ) -> io::Result<Arc<Self>> {
        let std_sock = crate::sockopt::bind_udp_inbound(local, opts)?;
        std_sock.set_nonblocking(true)?;
        let state = quinn::udp::UdpSocketState::new(quinn::udp::UdpSockRef::from(&std_sock))?;
        Ok(Arc::new(Self {
            io: tokio::net::UdpSocket::from_std(std_sock)?,
            state,
        }))
    }

    /// 同上，外加出站 `sendThrough`：官方把它当 `LocalAddr`（`resolveSrcAddr`），
    /// 给出了就先绑到 `via:0`，否则用调用方给的 `local`（通常是通配地址）。
    pub fn bind_with_opts_via(
        local: SocketAddr,
        opts: &crate::config::Sockopt,
        via: Option<std::net::IpAddr>,
    ) -> io::Result<Arc<Self>> {
        let local = match via {
            Some(ip) => SocketAddr::new(ip, 0),
            None => local,
        };
        let std_sock = crate::sockopt::bind_udp(local, opts)?;
        std_sock.set_nonblocking(true)?;
        let state = quinn::udp::UdpSocketState::new(quinn::udp::UdpSockRef::from(&std_sock))?;
        Ok(Arc::new(Self {
            io: tokio::net::UdpSocket::from_std(std_sock)?,
            state,
        }))
    }
}
impl fmt::Debug for PlainUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlainUdpSocket").finish()
    }
}
impl AsyncUdpSocket for PlainUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(PlainPoller { sock: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.io.try_io(tokio::io::Interest::WRITABLE, || {
            self.state
                .send(quinn::udp::UdpSockRef::from(&self.io), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                self.state
                    .recv(quinn::udp::UdpSockRef::from(&self.io), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}
struct PlainPoller {
    sock: Arc<PlainUdpSocket>,
}

impl fmt::Debug for PlainPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlainPoller").finish()
    }
}
impl UdpPoller for PlainPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sock.io.poll_send_ready(cx)
    }
}
/// UDP 侧的 `finalmask` 层：包级混淆/编解码，按配置链**正序**（链前 = 内层）逐层包裹。
#[derive(Clone, Debug)]
pub enum UdpLayer {
    /// `mkcp-legacy`：`original`（FNV32a + 长度 + 字异或）或 `aes128gcm`。
    MkcpLegacy(crate::mkcp_legacy::MkcpLegacy),
    Salamander(SalamanderMask),
    Sudoku(std::sync::Arc<crate::sudoku::SudokuMask>),
    /// `finalmask.udp.header-custom`（`mode: prefix`）的每包加头形态。
    HeaderCustom(std::sync::Arc<crate::hdr_custom_conf::HdrCustomUdpCfg>),
    /// `finalmask.udp.xdns`：DNS 隧道（客户端编进查询、服务端塞进应答）。
    Xdns(std::sync::Arc<crate::xdns::config::XdnsSettings>),
    /// `finalmask.udp.xicmp`：ICMP echo 隧道（`dgram` 决定非特权 ping socket / raw）。
    Xicmp(crate::xicmp::XicmpCfg),
    /// `finalmask.udp.realm`：STUN 探洞 + 信令 + 打洞的包装层（运行期在 `wrap_layers` 里接线）。
    /// 官方不限制它出现在 udp 链的哪个位置。
    Realm(std::sync::Arc<crate::realm::config::RealmCfg>),
    /// `finalmask.udp.noise`：发真实数据前先往同一目标灌一段噪音（无 `script` 形态）。
    Noise(std::sync::Arc<crate::noise_mask::NoiseCfg>),
}

/// 客户端侧的目标信息。`xicmp` 的 `ips` 为空时要拿目标的 IP；目标还是域名时
/// 官方直接报 `empty ip addresses`，所以这里要区分「域名」与已解析的 IP。
#[derive(Clone, Copy, Default)]
pub struct WrapDest {
    pub ip: Option<std::net::IpAddr>,
    pub is_domain: bool,
}

/// 把 `finalmask.udp` 链翻成可执行的层列表。`filter`/`udphop` 不在这一层（前者的
/// 运行期位置在入站 accept，后者是底层 socket），其余类型已在配置期拦掉。
pub fn layers_from_chain(chain: &[crate::config::MaskEntry]) -> Result<Vec<UdpLayer>, String> {
    let mut out = Vec::new();
    for entry in chain.iter() {
        match entry.kind.as_str() {
            "salamander" => out.push(UdpLayer::Salamander(SalamanderMask::from_settings(
                entry.settings.as_ref(),
            )?)),
            "sudoku" => out.push(UdpLayer::Sudoku(std::sync::Arc::new(
                crate::sudoku::SudokuMask::from_settings(entry.settings.as_ref())?,
            ))),
            "mkcp-legacy" => out.push(UdpLayer::MkcpLegacy(
                crate::mkcp_legacy::MkcpLegacy::from_settings(entry.settings.as_ref())?,
            )),
            "header-custom" => out.push(UdpLayer::HeaderCustom(std::sync::Arc::new(
                crate::hdr_custom_conf::from_udp_settings(entry.settings.as_ref())?,
            ))),
            "xdns" => out.push(UdpLayer::Xdns(std::sync::Arc::new(
                crate::xdns::config::from_settings(entry.settings.as_ref())?,
            ))),
            "xicmp" => out.push(UdpLayer::Xicmp(crate::xicmp::XicmpCfg::from_settings(
                entry.settings.as_ref(),
            )?)),
            // 与 xicmp 一致：这里只按配置建层（`-test` 需要能构建成功）；
            // 运行期的 STUN/信令/打洞在 `wrap_layers` 里接线。
            "realm" => out.push(UdpLayer::Realm(std::sync::Arc::new(
                crate::realm::config::from_settings(entry.settings.as_ref())?,
            ))),
            // `noise` 的 `script` 分支需要 Lua 运行时（配置期已在 `NoiseCfg::from_settings`
            // 里显式报错），`noise` 数组分支这里能完整建层。
            "noise" => out.push(UdpLayer::Noise(std::sync::Arc::new(
                crate::noise_mask::NoiseCfg::from_settings(entry.settings.as_ref())?,
            ))),
            _ => {}
        }
    }
    Ok(out)
}

/// 链里出现 realm 且它不在最内层（`layers` 末项）时返回 true。
pub fn realm_not_innermost(layers: &[UdpLayer]) -> bool {
    let has_realm = layers.iter().any(|l| matches!(l, UdpLayer::Realm(_)));
    let innermost_is_realm = layers
        .last()
        .map(|l| matches!(l, UdpLayer::Realm(_)))
        .unwrap_or(false);
    has_realm && !innermost_is_realm
}

/// 按层列表把底层 socket 逐层包起来（`is_client` 决定 header-custom 用哪一侧的序列）。
pub async fn wrap_layers(
    raw: std::sync::Arc<dyn AsyncUdpSocket>,
    layers: &[UdpLayer],
    is_client: bool,
    dest: WrapDest,
) -> io::Result<std::sync::Arc<dyn AsyncUdpSocket>> {
    // 官方 `FinalMask` 先把 udp 链 `slices.Reverse`，再按 i 从 0 起逐个
    // `WrapPacketConnClient(conn, ..)`（新层包在旧层**外面**）。两者合起来就是
    // 「配置最后一项最内层、第一项最外层」，与这里 `iter().rev()` 从后往前包等价。
    // 官方不限制 realm 的位置：它就是个普通 `PacketConn` 包装层，因此这里不再拒绝嵌套，
    // 只在 realm 不在最内层时打一条 Debug 提示（STUN/打洞包会经过外层编解码）。
    if realm_not_innermost(layers) {
        crate::log_line(
            crate::LogLevel::Debug,
            "finalmask realm: 不在 udp 链最内层；外层编码会参与 STUN/打洞包的收发（官方同语义）",
        );
    }
    let mut sock = raw;
    for layer in layers.iter().rev() {
        sock = match layer {
            UdpLayer::Salamander(mask) => SalamanderSocket::new(sock, mask)?,
            UdpLayer::Sudoku(mask) => SudokuSocket::new(sock, mask)?,
            UdpLayer::MkcpLegacy(mask) => MkcpLegacySocket::new(sock, mask.clone())?,
            // 官方 `xdns` 客户端自己 dial resolver（丢掉传入的裸 socket）；服务端包在裸 socket 上。
            UdpLayer::Xdns(cfg) => {
                if is_client {
                    crate::xdns::socket::XdnsClientSocket::new(cfg).await?
                } else {
                    crate::xdns::socket::XdnsServerSocket::new(cfg, sock)?
                }
            }
            // 官方 `xicmp` 两端都自己开 ICMP socket（丢掉传入的裸 UDP socket）。
            UdpLayer::Xicmp(cfg) => {
                if is_client {
                    crate::xicmp::XicmpClientSocket::new(cfg, dest.ip, dest.is_domain)?
                } else {
                    crate::xicmp::XicmpServerSocket::new(cfg)?
                }
            }
            // 官方把 realm 直接包在传入的 `net.PacketConn` 外（要复用同一个源端口做 STUN
            // 与打洞）。传进来的 sock 就是当前这一层的下层；realm 落在链里哪个位置，
            // STUN/打洞包就经过哪些外层编码，两端链序一致时编解码是对称的。
            UdpLayer::Realm(cfg) => {
                if is_client {
                    crate::realm::new_client(cfg, sock).await?
                } else {
                    crate::realm::new_server(cfg, sock).await?
                }
            }
            UdpLayer::Noise(cfg) => crate::noise_mask::NoiseSocket::new(sock, cfg.clone()),
            UdpLayer::HeaderCustom(cfg) => match cfg.mode {
                crate::hdr_custom_conf::UdpMode::Prefix => {
                    HeaderCustomSocket::new(sock, cfg.clone(), is_client)?
                }
                crate::hdr_custom_conf::UdpMode::Standalone => {
                    StandaloneSocket::new(sock, cfg.clone(), is_client)?
                }
            },
        };
    }
    Ok(sock)
}

/// 包一层 salamander 混淆的 QUIC socket（`packetSize` 命中时走 gecko 分片 + 重组）。
pub struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    ob: Salamander,
    gecko: Option<GeckoState>,
}

impl fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderSocket").finish()
    }
}
impl SalamanderSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, mask: &SalamanderMask) -> io::Result<Arc<Self>> {
        let gecko = match mask.gecko {
            None => None,
            Some((from, to)) => Some(GeckoState::new(from, to)?),
        };
        Ok(Arc::new(Self {
            inner,
            ob: Salamander::new(mask.password.as_bytes())?,
            gecko,
        }))
    }

    /// salamander 层：8B salt + 异或后交给内层 socket。
    fn send_obfs(&self, transmit: &Transmit, contents: &[u8]) -> io::Result<()> {
        let mut out = vec![0u8; contents.len() + SALT_LEN];
        self.ob.obfuscate(contents, &mut out);
        let inner = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &out,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        self.inner.try_send(&inner)
    }
}
impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(InnerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let Some(g) = self.gecko.as_ref() else {
            return self.send_obfs(transmit, transmit.contents);
        };
        if transmit.contents.is_empty() {
            return Ok(());
        }
        // 官方 `geckoConn.WriteTo`：QUIC long header（bit7 置位）才分片，短头直接混淆。
        if transmit.contents[0] & 0x80 == 0 {
            return self.send_obfs(transmit, transmit.contents);
        }
        let chunks = g.random_chunks();
        let chunk_size = transmit.contents.len() / chunks;
        let msg_id = g.next_msg_id();
        for i in 0..chunks {
            let start = i * chunk_size;
            let end = if i + 1 < chunks {
                start + chunk_size
            } else {
                transmit.contents.len()
            };
            let chunk = &transmit.contents[start..end];
            let pad_len = g.random_pad_len(chunk.len());
            let mut frame = vec![0u8; GECKO_HEADER + pad_len + chunk.len()];
            frame[0] = GECKO_FLAG_FRAGMENT;
            frame[1] = msg_id;
            frame[2] = ((i as u8) << 4) | (chunks as u8 & 0x0f);
            frame[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                use rand::RngCore as _;
                rand::rngs::OsRng.fill_bytes(&mut frame[GECKO_HEADER..GECKO_HEADER + pad_len]);
            }
            frame[GECKO_HEADER + pad_len..].copy_from_slice(chunk);
            self.send_obfs(transmit, &frame)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..8 {
            let n = match std::task::ready!(self.inner.poll_recv(cx, bufs, meta)) {
                Ok(n) => n,
                Err(e) => return Poll::Ready(Err(e)),
            };
            // 解 salt，再按 gecko 头决定「透传」还是「收进重组」。
            let mut kept: Vec<(Vec<u8>, RecvMeta)> = Vec::new();
            for i in 0..n {
                let len = meta[i].len;
                if len <= SALT_LEN {
                    continue;
                }
                let raw = bufs[i][..len].to_vec();
                let mut plain = vec![0u8; len - SALT_LEN];
                let got = self.ob.deobfuscate(&raw, &mut plain);
                if got == 0 {
                    continue;
                }
                let Some(g) = self.gecko.as_ref() else {
                    kept.push((plain, meta[i]));
                    continue;
                };
                if plain[0] & GECKO_FLAG_FRAGMENT == 0 {
                    kept.push((plain, meta[i]));
                    continue;
                }
                let Some((hdr, payload)) = decode_frame(&plain) else {
                    continue;
                };
                if let Some(out) = g.accept_chunk(meta[i].addr, hdr, payload) {
                    kept.push((out, meta[i]));
                }
            }
            if kept.is_empty() {
                continue;
            }
            for (j, (payload, src_meta)) in kept.iter().enumerate() {
                let cap = bufs[j].len();
                let len = payload.len().min(cap);
                bufs[j][..len].copy_from_slice(&payload[..len]);
                // 关键：压缩后要连 `addr`/`ecn`/`dst_ip` 一起搬，否则 quinn 会把包
                // 记到错误的连接上（表现为握手成功后数据面全丢）。
                meta[j] = *src_meta;
                meta[j].len = len;
                // 一个 buffer 只剩一个 datagram：stride 必须等于它的长度，
                // 否则 quinn 会按 GRO 的旧分段（可能 527/1193 字节）切分我们重组出的包。
                meta[j].stride = len;
            }
            return Poll::Ready(Ok(kept.len()));
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}
const GECKO_FLAG_FRAGMENT: u8 = 0x80;
const GECKO_HEADER: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
const GECKO_DEFAULT_MIN_PKT: usize = 512;
const GECKO_DEFAULT_MAX_PKT: usize = 1200;
const GECKO_BUFFER_SIZE: usize = 2048;
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy)]
struct FrameHeader {
    pad_len: u16,
    msg_id: u8,
    chunk_idx: u8,
    total_chunks: u8,
}

struct GeckoEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    deadline: std::time::Instant,
}

struct GeckoInner {
    entries: std::collections::HashMap<(SocketAddr, u8), GeckoEntry>,
    per_source: std::collections::HashMap<SocketAddr, usize>,
}

/// 官方 `geckoConn` 的发送参数与重组表。
struct GeckoState {
    min_pkt: usize,
    max_pkt: usize,
    msg_id: std::sync::atomic::AtomicU8,
    inner: std::sync::Mutex<GeckoInner>,
}

impl GeckoState {
    /// 官方 `NewGeckoConnClient` 的运行期校验：0 → 默认值，再判 `min>0 && min<=max && max<=2048`。
    fn new(from: u16, to: u16) -> io::Result<Self> {
        let min_pkt = if from == 0 {
            GECKO_DEFAULT_MIN_PKT
        } else {
            from as usize
        };
        let max_pkt = if to == 0 {
            GECKO_DEFAULT_MAX_PKT
        } else {
            to as usize
        };
        if min_pkt == 0 || min_pkt > max_pkt || max_pkt > GECKO_BUFFER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gecko: invalid min/max packet size",
            ));
        }
        Ok(Self {
            min_pkt,
            max_pkt,
            msg_id: std::sync::atomic::AtomicU8::new(0),
            inner: std::sync::Mutex::new(GeckoInner {
                entries: std::collections::HashMap::new(),
                per_source: std::collections::HashMap::new(),
            }),
        })
    }

    fn next_msg_id(&self) -> u8 {
        use std::sync::atomic::Ordering;
        self.msg_id.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }

    fn random_chunks(&self) -> usize {
        GECKO_MIN_CHUNKS + rand_intn(GECKO_MAX_CHUNKS - GECKO_MIN_CHUNKS + 1)
    }

    /// 官方 `randomPadLen`：把分片补到 [max(minPkt, base), maxPkt] 的随机长度。
    fn random_pad_len(&self, chunk_len: usize) -> usize {
        let base = SALT_LEN + GECKO_HEADER + chunk_len;
        let lo = self.min_pkt.max(base);
        if lo > self.max_pkt {
            return 0;
        }
        lo - base + rand_intn(self.max_pkt - lo + 1)
    }

    fn accept_chunk(&self, addr: SocketAddr, h: FrameHeader, payload: &[u8]) -> Option<Vec<u8>> {
        let mut inner = self.inner.lock_ok();
        Self::gc_locked(&mut inner);
        let key = (addr, h.msg_id);
        let total = h.total_chunks as usize;
        if !inner.entries.contains_key(&key) {
            if inner.per_source.get(&addr).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if inner.entries.len() >= GECKO_MAX_REASSEMBLY {
                // 官方按 deadline 淘汰最老的一组。
                let oldest = inner
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.deadline)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    Self::drop_locked(&mut inner, k);
                }
            }
            inner.entries.insert(
                key,
                GeckoEntry {
                    chunks: vec![None; total],
                    received: 0,
                    deadline: std::time::Instant::now() + GECKO_REASSEMBLY_TTL,
                },
            );
            *inner.per_source.entry(addr).or_insert(0) += 1;
        }
        let entry = inner.entries.get_mut(&key)?;
        if entry.chunks.len() != total {
            // 官方：同一 msgID 的分片数不一致时丢弃。
            return None;
        }
        let idx = h.chunk_idx as usize;
        if idx >= entry.chunks.len() || entry.chunks[idx].is_some() {
            return None;
        }
        entry.chunks[idx] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < entry.chunks.len() {
            return None;
        }
        let mut out = Vec::new();
        for c in entry.chunks.iter() {
            out.extend_from_slice(c.as_deref().unwrap_or(&[]));
        }
        Self::drop_locked(&mut inner, key);
        Some(out)
    }

    fn gc_locked(inner: &mut GeckoInner) {
        let now = std::time::Instant::now();
        let expired: Vec<(SocketAddr, u8)> = inner
            .entries
            .iter()
            .filter(|(_, e)| now > e.deadline)
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            Self::drop_locked(inner, k);
        }
    }

    fn drop_locked(inner: &mut GeckoInner, key: (SocketAddr, u8)) {
        if inner.entries.remove(&key).is_some() {
            if let Some(c) = inner.per_source.get_mut(&key.0) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    inner.per_source.remove(&key.0);
                }
            }
        }
    }
}
/// 官方 `decodeFrame`：`0x80` 标志 + `msgID` + `chunkIdx:4|totalChunks:4` + padLen。
fn decode_frame(data: &[u8]) -> Option<(FrameHeader, &[u8])> {
    if data.len() < GECKO_HEADER || data[0] & GECKO_FLAG_FRAGMENT == 0 {
        return None;
    }
    let h = FrameHeader {
        msg_id: data[1],
        chunk_idx: data[2] >> 4,
        total_chunks: data[2] & 0x0f,
        pad_len: u16::from_be_bytes([data[3], data[4]]),
    };
    let total = h.total_chunks as usize;
    if !(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&total) || h.chunk_idx as usize >= total {
        return None;
    }
    let off = GECKO_HEADER + h.pad_len as usize;
    if off > data.len() {
        return None;
    }
    Some((h, &data[off..]))
}

fn rand_intn(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    use rand::RngCore as _;
    let mut b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut b);
    (u32::from_be_bytes(b) as usize) % n
}

pub(crate) struct InnerPoller {
    pub(crate) inner: Pin<Box<dyn UdpPoller>>,
}

impl fmt::Debug for InnerPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InnerPoller").finish()
    }
}
impl UdpPoller for InnerPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_writable(cx)
    }
}

// ------------------------------------------------------- sudoku（UDP 外观变换）

/// 官方 `sudoku.NewUDPConn` 的 quinn 侧对应物：
/// 发送前把明文编码成「提示字符 + padding」的字节流，接收后只挑提示字符还原。
pub struct SudokuSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    tables: Arc<Vec<crate::sudoku::Table>>,
    padding: (u8, u8),
    /// 接收暂存：sudoku 会把包放大 4~5 倍，quinn 自己的 bufs（按 MSS 1200 分配）读不下，
    /// 所以这里用一个 64KiB buffer 直接向内层 socket 取原始大包。
    scratch: std::sync::Mutex<Vec<u8>>,
}

impl fmt::Debug for SudokuSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SudokuSocket").finish()
    }
}

impl SudokuSocket {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        mask: &crate::sudoku::SudokuMask,
    ) -> io::Result<Arc<Self>> {
        let tables = mask
            .build_tables()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Arc::new(Self {
            inner,
            tables: Arc::new(tables),
            padding: mask.padding(),
            scratch: std::sync::Mutex::new(vec![0u8; 65535]),
        }))
    }
}

impl AsyncUdpSocket for SudokuSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(InnerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        // quinn 的 GSO：`segment_size` 非空时 `contents` 是若干等长分段，必须逐段编码发送，
        // 否则会把多个 datagram 编成一条连续字符流、对端只能解出一个包。
        let seg = transmit
            .segment_size
            .filter(|s| *s > 0 && *s < transmit.contents.len())
            .unwrap_or(transmit.contents.len());
        for chunk in transmit.contents.chunks(seg) {
            // 官方 `udpConn.WriteTo`：编码失败时丢包并返回成功（`return 0, nil`）。
            let encoded = match crate::sudoku::encode_datagram(&self.tables, self.padding, chunk) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let inner = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &encoded,
                segment_size: None,
                src_ip: None,
            };
            self.inner.try_send(&inner)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..8 {
            if bufs.is_empty() || meta.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut scratch = self.scratch.lock_ok();
            let mut raw_meta = [RecvMeta {
                addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            }];
            let n = match std::task::ready!(self.inner.poll_recv(
                cx,
                &mut [std::io::IoSliceMut::new(&mut scratch[..])],
                &mut raw_meta
            )) {
                Ok(n) => n,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let mut kept: Vec<(Vec<u8>, RecvMeta)> = Vec::new();
            if n > 0 {
                let src = raw_meta[0];
                let len = src.len.min(scratch.len());
                if len > 0 {
                    let raw = &scratch[..len];
                    // 官方 `ReadFrom`：解码失败 / 提示残片 / 超长一律丢包并继续读。
                    if let Some(decoded) = crate::sudoku::decode_datagram(&self.tables, raw) {
                        if decoded.len() <= bufs[0].len() {
                            kept.push((decoded, src));
                        }
                    }
                }
            }
            if kept.is_empty() {
                continue;
            }
            for (j, (payload, src_meta)) in kept.iter().enumerate() {
                let cap = bufs[j].len();
                let len = payload.len().min(cap);
                bufs[j][..len].copy_from_slice(&payload[..len]);
                // 与 gecko 相同的压缩规则：整条 RecvMeta 搬走 + `stride` 改写为单包长度。
                meta[j] = *src_meta;
                meta[j].len = len;
                meta[j].stride = len;
            }
            return Poll::Ready(Ok(kept.len()));
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

/// `mode: standalone`：先用 `client` 序列发一个握手包、等对端用 `server` 序列应答，之后**裸传**。
///
/// 官方客户端在自己的后台 reader 线程里完成握手（`udpCustomStandaloneClientConn`），`WriteTo`
/// 在握手完成前是**阻塞**的。quinn 的 `AsyncUdpSocket` 不能阻塞，所以这里改成：未握手时发握手包
/// 并把业务包暂存（每对端最多 16 个，与官方 queue 深度一致），`poll_recv` 收到应答后立刻补发。
/// 服务端侧只做两件事：收到「长度 == read 且匹配 client 序列」的包就回一个 server 序列应答并吞掉，
/// 其余包原样交给上层；服务端发送方向**不加头**。
pub struct StandaloneSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    is_client: bool,
    /// 客户端 = `client` 序列（发握手）、服务端 = `server` 序列（发应答）。
    send_items: Vec<crate::hdr_custom::Item>,
    recv_items: Vec<crate::hdr_custom::Item>,
    read: usize,
    /// 客户端：已完成握手的对端（官方 `stateStore` 的 5s TTL）。
    established: std::sync::Mutex<
        std::collections::HashMap<
            String,
            (
                std::collections::HashMap<String, Vec<u8>>,
                std::time::Instant,
            ),
        >,
    >,
    /// 客户端：握手期间暂存的业务包。
    pending: std::sync::Mutex<
        std::collections::HashMap<
            String,
            Vec<(
                SocketAddr,
                Vec<u8>,
                Option<quinn::udp::EcnCodepoint>,
                Option<usize>,
            )>,
        >,
    >,
    /// 客户端：握手包里 `capture` 到的变量，供应答的 `match` 当初始值。
    hello_vars: std::sync::Mutex<
        std::collections::HashMap<String, std::collections::HashMap<String, Vec<u8>>>,
    >,
}

/// 官方 `udpCustomStandaloneClientConn.queue` 的深度。
const STANDALONE_QUEUE: usize = 16;

impl fmt::Debug for StandaloneSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StandaloneSocket")
            .field("client", &self.is_client)
            .finish()
    }
}

impl StandaloneSocket {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        cfg: Arc<crate::hdr_custom_conf::HdrCustomUdpCfg>,
        is_client: bool,
    ) -> io::Result<Arc<Self>> {
        let client_saved = crate::hdr_custom::collect_saved_sizes(&cfg.client);
        // 客户端 read = measure(server, clientSaved)；服务端 read = measure(client, nil)。
        let (send_items, recv_items, read) = if is_client {
            (
                cfg.client.clone(),
                cfg.server.clone(),
                crate::hdr_custom::measure_items(&cfg.server, Some(&client_saved)),
            )
        } else {
            (
                cfg.server.clone(),
                cfg.client.clone(),
                crate::hdr_custom::measure_items(&cfg.client, None),
            )
        };
        let read = read.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Arc::new(Self {
            inner,
            is_client,
            send_items,
            recv_items,
            read,
            established: std::sync::Mutex::new(std::collections::HashMap::new()),
            pending: std::sync::Mutex::new(std::collections::HashMap::new()),
            hello_vars: std::sync::Mutex::new(std::collections::HashMap::new()),
        }))
    }

    fn established_get(&self, key: &str) -> Option<std::collections::HashMap<String, Vec<u8>>> {
        let mut map = self.established.lock().ok()?;
        match map.get(key) {
            Some((vars, expires)) => {
                if std::time::Instant::now() > *expires {
                    map.remove(key);
                    None
                } else {
                    Some(vars.clone())
                }
            }
            None => None,
        }
    }

    fn established_set(&self, key: &str, vars: std::collections::HashMap<String, Vec<u8>>) {
        if let Ok(mut map) = self.established.lock() {
            map.insert(
                key.to_string(),
                (vars, std::time::Instant::now() + UDP_STATE_TTL),
            );
        }
    }

    /// 客户端握手：发 `client` 序列并暂存业务包。
    fn begin_handshake(&self, transmit: &Transmit) -> io::Result<()> {
        let local = self.inner.local_addr().ok();
        let mut ctx = crate::hdr_custom::Ctx::new();
        crate::hdr_custom::load_metadata(&mut ctx, local, Some(transmit.destination));
        let hello = crate::hdr_custom::evaluate_items(&self.send_items, &mut ctx)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let hello_t = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &hello,
            segment_size: None,
            src_ip: None,
        };
        self.inner.try_send(&hello_t)?;
        let key = udp_state_key(transmit.destination);
        if let Ok(mut hv) = self.hello_vars.lock() {
            hv.insert(key.clone(), ctx.vars.clone());
        }
        if let Ok(mut q) = self.pending.lock() {
            let slot = q.entry(key).or_default();
            if slot.len() >= STANDALONE_QUEUE {
                slot.remove(0);
            }
            slot.push((
                transmit.destination,
                transmit.contents.to_vec(),
                transmit.ecn,
                transmit.segment_size,
            ));
        }
        Ok(())
    }

    /// 握手完成后补发暂存的业务包（裸发）。
    fn flush_pending(&self, key: &str) {
        let taken = self.pending.lock().ok().and_then(|mut q| q.remove(key));
        if let Some(list) = taken {
            for (dest, contents, ecn, segment_size) in list {
                let t = Transmit {
                    destination: dest,
                    ecn,
                    contents: &contents,
                    segment_size,
                    src_ip: None,
                };
                let _ = self.inner.try_send(&t);
            }
        }
    }

    /// 客户端接收：先判是不是握手应答（长度 == read 且匹配 server 序列），是就吞掉。
    fn try_complete_handshake(&self, addr: SocketAddr, data: &[u8]) -> bool {
        if data.len() != self.read {
            return false;
        }
        let key = udp_state_key(addr);
        let initial = self
            .hello_vars
            .lock()
            .ok()
            .and_then(|m| m.get(&key).cloned());
        match crate::hdr_custom::match_items(&self.recv_items, data, self.read, initial.as_ref()) {
            Some(vars) => {
                self.established_set(&key, vars);
                if let Ok(mut hv) = self.hello_vars.lock() {
                    hv.remove(&key);
                }
                self.flush_pending(&key);
                true
            }
            None => false,
        }
    }

    /// 服务端接收：`n == read` 且匹配 client 序列时回一个 server 序列应答（不进上层）。
    fn try_answer_handshake(&self, addr: SocketAddr, data: &[u8]) {
        if data.len() != self.read {
            return;
        }
        let Some(vars) = crate::hdr_custom::match_items(&self.recv_items, data, self.read, None)
        else {
            return;
        };
        let local = self.inner.local_addr().ok();
        let mut ctx = crate::hdr_custom::Ctx::new();
        crate::hdr_custom::load_metadata(&mut ctx, local, Some(addr));
        ctx.vars = vars.clone();
        let Ok(response) = crate::hdr_custom::evaluate_items(&self.send_items, &mut ctx) else {
            return;
        };
        let t = Transmit {
            destination: addr,
            ecn: None,
            contents: &response,
            segment_size: None,
            src_ip: None,
        };
        let _ = self.inner.try_send(&t);
    }
}

impl AsyncUdpSocket for StandaloneSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(InnerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if !self.is_client {
            // 服务端发送方向完全裸传（握手应答由 `try_answer_handshake` 单独发）。
            return self.inner.try_send(transmit);
        }
        if self
            .established_get(&udp_state_key(transmit.destination))
            .is_some()
        {
            return self.inner.try_send(transmit);
        }
        self.begin_handshake(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..8 {
            let n = match std::task::ready!(self.inner.poll_recv(cx, bufs, meta)) {
                Ok(n) => n,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let mut kept: Vec<(Vec<u8>, RecvMeta)> = Vec::new();
            for i in 0..n {
                let len = meta[i].len;
                let raw = bufs[i][..len].to_vec();
                if self.is_client {
                    if self.try_complete_handshake(meta[i].addr, &raw) {
                        continue;
                    }
                } else {
                    let matched = len == self.read
                        && crate::hdr_custom::match_items(&self.recv_items, &raw, self.read, None)
                            .is_some();
                    if matched {
                        self.try_answer_handshake(meta[i].addr, &raw);
                        continue;
                    }
                }
                kept.push((raw, meta[i]));
            }
            if kept.is_empty() {
                continue;
            }
            for (j, (payload, src_meta)) in kept.iter().enumerate() {
                let cap = bufs[j].len();
                let len = payload.len().min(cap);
                bufs[j][..len].copy_from_slice(&payload[..len]);
                meta[j] = *src_meta;
                meta[j].len = len;
                meta[j].stride = len;
            }
            return Poll::Ready(Ok(kept.len()));
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

// ------------------------------------------------- finalmask.udp.header-custom

/// 官方 `header-custom` 的 UDP 侧两种形态，rxray 两种都实现：
/// - `prefix`：每包加头；
/// - `standalone`：先用 `client` 序列发一个握手包、等对端用 `server` 序列应答，之后裸传。
///
/// 单测见 `standalone_server_answers_hello_and_passes_through` /
/// `standalone_client_handshakes_then_sends_bare`；端到端见
/// `testenv/e2e/hysteria_outbound.py` 的 `hc-standalone+salamander` 组合。
pub struct HeaderCustomSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    cfg: Arc<crate::hdr_custom_conf::HdrCustomUdpCfg>,
    is_client: bool,
    send_items: Vec<crate::hdr_custom::Item>,
    recv_items: Vec<crate::hdr_custom::Item>,
    /// 发送头的固定长度（官方 `merged`），生成长度不一致时整包丢弃。
    send_len: usize,
    /// 接收时要剥掉的字节数（官方 `read`）。
    read: usize,
    state: std::sync::Mutex<
        std::collections::HashMap<
            String,
            (
                std::collections::HashMap<String, Vec<u8>>,
                std::time::Instant,
            ),
        >,
    >,
    vars: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
}

fn udp_state_key(addr: std::net::SocketAddr) -> String {
    addr.to_string()
}

const UDP_STATE_TTL: Duration = Duration::from_secs(5);

impl fmt::Debug for HeaderCustomSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderCustomSocket")
            .field("client", &self.is_client)
            .finish()
    }
}

impl HeaderCustomSocket {
    /// 官方 `NewConnClientUDP` / `NewConnServerUDP` 的等价构造：两侧的发送/接收序列互换。
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        cfg: Arc<crate::hdr_custom_conf::HdrCustomUdpCfg>,
        is_client: bool,
    ) -> io::Result<Arc<Self>> {
        let (send_items, recv_items) = if is_client {
            (cfg.client.clone(), cfg.server.clone())
        } else {
            (cfg.server.clone(), cfg.client.clone())
        };
        // 官方两侧都用 **client 序列** 的 capture 尺寸作为 fallback：
        // 客户端 `read = measure(server, clientSaved)`，服务端 `merged = measure(server, clientSaved)`；
        // 而 `client` 序列自身的宽度（客户端 merged / 服务端 read）不带 fallback（nil）。
        let client_saved = crate::hdr_custom::collect_saved_sizes(&cfg.client);
        let (send_len, read) = if is_client {
            (
                crate::hdr_custom::measure_items(&cfg.client, Some(&client_saved)),
                crate::hdr_custom::measure_items(&cfg.server, Some(&client_saved)),
            )
        } else {
            (
                crate::hdr_custom::measure_items(&cfg.server, Some(&client_saved)),
                crate::hdr_custom::measure_items(&cfg.client, None),
            )
        };
        let send_len = send_len.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let read = read.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Arc::new(Self {
            inner,
            cfg,
            is_client,
            send_items,
            recv_items,
            send_len,
            read,
            state: std::sync::Mutex::new(std::collections::HashMap::new()),
            vars: std::sync::Mutex::new(std::collections::HashMap::new()),
        }))
    }

    fn state_get(&self, key: &str) -> Option<std::collections::HashMap<String, Vec<u8>>> {
        let mut map = self.state.lock().ok()?;
        match map.get(key) {
            Some((vars, expires)) => {
                if std::time::Instant::now() > *expires {
                    map.remove(key);
                    None
                } else {
                    Some(vars.clone())
                }
            }
            None => None,
        }
    }

    fn state_set(&self, key: &str, vars: std::collections::HashMap<String, Vec<u8>>) {
        if let Ok(mut map) = self.state.lock() {
            map.insert(
                key.to_string(),
                (vars, std::time::Instant::now() + UDP_STATE_TTL),
            );
        }
    }

    /// 官方 `WriteTo`：先算头（长度必须等于 `merged`），再拼 payload 整包发出。
    fn send_with_header(&self, transmit: &Transmit) -> io::Result<()> {
        let mut ctx = crate::hdr_custom::Ctx::new();
        let local = self.inner.local_addr().ok();
        crate::hdr_custom::load_metadata(&mut ctx, local, Some(transmit.destination));
        if let Some(vars) = self.state_get(&udp_state_key(transmit.destination)) {
            ctx.vars = vars;
        } else if let Ok(vars) = self.vars.lock() {
            if !vars.is_empty() {
                ctx.vars = vars.clone();
            }
        }
        let header = match crate::hdr_custom::evaluate_items(&self.send_items, &mut ctx) {
            Ok(h) => h,
            // 官方出错时也是「静默丢弃」：返回 (0, nil) 而不是把包发出去。
            Err(_) => return Ok(()),
        };
        if header.len() != self.send_len {
            return Ok(());
        }
        self.state_set(&udp_state_key(transmit.destination), ctx.vars);
        let mut packet = header;
        packet.extend_from_slice(transmit.contents);
        let inner = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &packet,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        self.inner.try_send(&inner)
    }
}

impl AsyncUdpSocket for HeaderCustomSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(InnerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.send_with_header(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // 与官方 `ReadFrom` 的 `for { ... continue }` 一致：不匹配的包丢掉后接着读。
        for _ in 0..8 {
            let n = match std::task::ready!(self.inner.poll_recv(cx, bufs, meta)) {
                Ok(n) => n,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let mut kept: Vec<(Vec<u8>, RecvMeta)> = Vec::new();
            for i in 0..n {
                let len = meta[i].len;
                let key = udp_state_key(meta[i].addr);
                let initial = self.state_get(&key);
                let raw = bufs[i][..len].to_vec();
                if let Some(vars) = crate::hdr_custom::match_items(
                    &self.recv_items,
                    &raw,
                    self.read,
                    initial.as_ref(),
                ) {
                    if let Ok(mut v) = self.vars.lock() {
                        *v = vars.clone();
                    }
                    self.state_set(&key, vars);
                    kept.push((raw[self.read..].to_vec(), meta[i]));
                }
            }
            if kept.is_empty() {
                continue;
            }
            for (j, (payload, src_meta)) in kept.iter().enumerate() {
                let cap = bufs[j].len();
                let len = payload.len().min(cap);
                bufs[j][..len].copy_from_slice(&payload[..len]);
                meta[j] = *src_meta;
                meta[j].len = len;
                meta[j].stride = len;
            }
            return Poll::Ready(Ok(kept.len()));
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_cfg(
        mode: &str,
        client: serde_json::Value,
        server: serde_json::Value,
    ) -> Arc<crate::hdr_custom_conf::HdrCustomUdpCfg> {
        Arc::new(
            crate::hdr_custom_conf::from_udp_settings(Some(&serde_json::json!({
                "mode": mode, "client": client, "server": server
            })))
            .unwrap(),
        )
    }

    async fn recv_once(
        sock: &dyn AsyncUdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        let mut meta = [RecvMeta::default()];
        let mut bufs = [std::io::IoSliceMut::new(buf)];
        std::future::poll_fn(move |cx| {
            let poll = sock.poll_recv(cx, &mut bufs, &mut meta);
            // `poll_recv` 返回的是**包数**（batch），单包字节数在 `meta[0].len`。
            poll.map(|r| r.map(|n| (if n == 0 { 0 } else { meta[0].len }, meta[0].addr)))
        })
        .await
    }

    /// 裸 socket 的 `try_send` 在刚绑定时可能是 `WouldBlock`（quinn 会重试），测试里手动退避。
    async fn send_retry(sock: &dyn AsyncUdpSocket, t: &Transmit<'_>) {
        for _ in 0..20 {
            match sock.try_send(t) {
                Ok(()) => return,
                // 测试跑在 current_thread runtime 上，必须让出线程让 IO driver 推进 readiness。
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
                Err(e) => panic!("try_send failed: {e}"),
            }
        }
        panic!("try_send kept returning WouldBlock");
    }

    #[tokio::test]
    async fn standalone_server_answers_hello_and_passes_through() {
        let srv_raw = PlainUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_raw.local_addr().unwrap();
        let cfg = udp_cfg(
            "standalone",
            serde_json::json!([{"rand": 4, "capture": "tag"}, {"packet": [72, 67]}]),
            serde_json::json!([{"packet": [49, 50]}, {"reuse": "tag"}]),
        );
        let srv = StandaloneSocket::new(srv_raw.clone(), cfg, false).unwrap();

        // 对端发一个 6 字节握手包：服务端应回 6 字节（"12" + 捕获的 4 字节），且不交给上层。
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hello = [1u8, 2, 3, 4, b'H', b'C'];
        peer.send_to(&hello, srv_addr).await.unwrap();

        let mut buf = [0u8; 2048];
        let handed_up = tokio::time::timeout(
            Duration::from_millis(400),
            recv_once(srv.as_ref(), &mut buf),
        )
        .await;
        assert!(handed_up.is_err(), "握手包不该被交给上层");

        let mut resp = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_millis(400), peer.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 6);
        assert_eq!(&resp[..2], b"12");
        assert_eq!(&resp[2..6], &[1, 2, 3, 4]);

        // 普通包裸传交给上层。
        peer.send_to(b"plain-payload", srv_addr).await.unwrap();
        let (n, from) = tokio::time::timeout(
            Duration::from_millis(400),
            recv_once(srv.as_ref(), &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n], b"plain-payload");
        assert_eq!(from, peer.local_addr().unwrap());
    }

    #[tokio::test]
    async fn standalone_client_handshakes_then_sends_bare() {
        let cli_raw = PlainUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let cli_addr = cli_raw.local_addr().unwrap();
        let srv_raw = PlainUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_raw.local_addr().unwrap();
        let cfg = udp_cfg(
            "standalone",
            serde_json::json!([{"rand": 4, "capture": "tag"}, {"packet": [72, 67]}]),
            serde_json::json!([{"packet": [49, 50]}, {"reuse": "tag"}]),
        );
        let cli = StandaloneSocket::new(cli_raw.clone(), cfg.clone(), true).unwrap();
        // 服务端侧只需要构造一次验证「read 长度一致」；实际应答在测试里手搓（走裸 socket）。
        let _srv = StandaloneSocket::new(srv_raw.clone(), cfg, false).unwrap();

        // 首次发送只出握手包，业务包被暂存。
        let t = Transmit {
            destination: srv_addr,
            ecn: None,
            contents: b"business-1",
            segment_size: None,
            src_ip: None,
        };
        send_retry(cli.as_ref(), &t).await;
        let mut buf = [0u8; 2048];
        // 握手包直接落在裸 socket 上（服务端侧的 StandaloneSocket 还没被 poll）。
        let (n, from) = tokio::time::timeout(
            Duration::from_millis(400),
            recv_once(srv_raw.as_ref(), &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(n, 6);
        assert_eq!(&buf[4..6], b"HC");
        assert_eq!(from, cli_addr);
        let hello = buf[..6].to_vec();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(250),
                recv_once(srv_raw.as_ref(), &mut buf)
            )
            .await
            .is_err(),
            "握手完成前不该有业务包"
        );

        // 服务端回应答（"12" + 捕获的 4 字节）→ 客户端把它吞掉，并补发暂存的业务包。
        let mut response = vec![b'1', b'2'];
        response.extend_from_slice(&hello[..4]);
        let rt = Transmit {
            destination: cli_addr,
            ecn: None,
            contents: &response,
            segment_size: None,
            src_ip: None,
        };
        send_retry(srv_raw.as_ref(), &rt).await;
        let mut sink = [0u8; 2048];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(400),
                recv_once(cli.as_ref(), &mut sink)
            )
            .await
            .is_err(),
            "握手应答不该被交给上层"
        );
        let (n2, _) = tokio::time::timeout(
            Duration::from_millis(500),
            recv_once(srv_raw.as_ref(), &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n2], b"business-1");

        // 握手完成后就是裸传：不再出现 6 字节头。
        send_retry(cli.as_ref(), &t).await;
        let (n3, _) = tokio::time::timeout(
            Duration::from_millis(400),
            recv_once(srv_raw.as_ref(), &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n3], b"business-1");
    }

    #[test]
    fn realm_position_is_not_restricted() {
        // 官方不要求 realm 在最内层；配置期建层与位置判定都只做提示性检查。
        use crate::config::MaskEntry;
        let realm = MaskEntry {
            kind: "realm".to_string(),
            settings: Some(serde_json::json!({
                "url": "realm://t@127.0.0.1:8080/id", "stunServers": ["127.0.0.1:3478"]
            })),
        };
        let sal = MaskEntry {
            kind: "salamander".to_string(),
            settings: Some(serde_json::json!({"password": "p"})),
        };
        // 正序链：第一项最外层、末项最内层（官方 `slices.Reverse` 后逐层 wrap）。
        let layers = layers_from_chain(&[realm.clone(), sal.clone()]).unwrap();
        assert_eq!(layers.len(), 2);
        assert!(realm_not_innermost(&layers), "realm 在最外层时应提示");
        let layers = layers_from_chain(&[sal, realm]).unwrap();
        assert!(!realm_not_innermost(&layers), "realm 在最内层时不该提示");
    }

    #[test]
    fn salamander_round_trip() {
        let ob = Salamander::new(b"secret-psk").unwrap();
        let msg = b"hello salamander";
        let mut wire = vec![0u8; msg.len() + SALT_LEN];
        ob.obfuscate(msg, &mut wire);
        assert_ne!(&wire[SALT_LEN..], &msg[..]);
        let mut back = vec![0u8; msg.len()];
        assert_eq!(ob.deobfuscate(&wire, &mut back), msg.len());
        assert_eq!(&back, msg);
        // 短包（只有 salt 或更短）解不出内容。
        assert_eq!(ob.deobfuscate(&wire[..SALT_LEN], &mut back), 0);
        // 相同明文两次加密，salt 随机 => 两次密文不同（key 也随之不同）。
        let mut w2 = vec![0u8; msg.len() + SALT_LEN];
        ob.obfuscate(msg, &mut w2);
        assert_ne!(wire, w2);
        // PSK 下限 4 字节（官方 `PSK must be at least 4 bytes`）。
        let err = match Salamander::new(b"abc") {
            Err(e) => e,
            Ok(_) => panic!("short PSK must be rejected"),
        };
        assert_eq!(err.to_string(), "PSK must be at least 4 bytes");
    }

    #[test]
    fn salamander_mask_settings() {
        let v: serde_json::Value = serde_json::json!({"password":"pw"});
        let m = SalamanderMask::from_settings(Some(&v)).unwrap();
        assert_eq!(m.password, "pw");
        // gecko 分支（packetSize）本批显式拒绝。
        // 官方 `Int32Range` 只吃字符串/整数：对象形式直接 Invalid integer range。
        let v: serde_json::Value =
            serde_json::json!({"password":"pw","packetSize":{"from":512,"to":1200}});
        let err = match SalamanderMask::from_settings(Some(&v)) {
            Err(e) => e,
            Ok(_) => panic!("object packetSize must be rejected"),
        };
        assert_eq!(
            err,
            "Invalid integer range, expected either string of form \"1-2\" or plain integer."
        );
        // 字符串形式命中 gecko 分支（`packetSize` 分片 + 重组）。
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":"512-1200"});
        let m = SalamanderMask::from_settings(Some(&v)).unwrap();
        assert_eq!(m.gecko, Some((512, 1200)));
        // `0-1200`：官方 Build 期 `gecko: invalid min/max packet size`。
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":"0-1200"});
        let err = match SalamanderMask::from_settings(Some(&v)) {
            Err(e) => e,
            Ok(_) => panic!("invalid gecko range must be rejected"),
        };
        assert_eq!(err, "gecko: invalid min/max packet size");
        // `1200-512` 会先排序再判断（From=512 / To=1200）。
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":"1200-512"});
        let m = SalamanderMask::from_settings(Some(&v)).unwrap();
        assert_eq!(m.gecko, Some((512, 1200)));
        // 整数 800：From = To = 800，也走 gecko。
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":800});
        let m = SalamanderMask::from_settings(Some(&v)).unwrap();
        assert_eq!(m.gecko, Some((800, 800)));
    }

    #[test]
    fn gecko_frame_codec_and_reassembly() {
        // 编码 → 解码往返：`0x80` 标志、padLen 大端、chunkIdx|totalChunks 半字节。
        let mut out = vec![0u8; GECKO_HEADER + 3 + 5];
        let h = FrameHeader {
            pad_len: 3,
            msg_id: 7,
            chunk_idx: 2,
            total_chunks: 4,
        };
        out[0] = GECKO_FLAG_FRAGMENT;
        out[1] = h.msg_id;
        out[2] = (h.chunk_idx << 4) | (h.total_chunks & 0x0f);
        out[3..5].copy_from_slice(&h.pad_len.to_be_bytes());
        out[GECKO_HEADER + 3..].copy_from_slice(b"hello");
        let (got, payload) = decode_frame(&out).unwrap();
        assert_eq!(got.msg_id, 7);
        assert_eq!(got.chunk_idx, 2);
        assert_eq!(got.total_chunks, 4);
        assert_eq!(got.pad_len, 3);
        assert_eq!(payload, b"hello");
        // 非法：chunkIdx 越界、分片数越界、长度不足。
        let mut bad = out.clone();
        bad[2] = (4 << 4) | 4;
        assert!(decode_frame(&bad).is_none());
        let mut bad2 = out.clone();
        bad2[2] = 9;
        assert!(decode_frame(&bad2).is_none());
        assert!(decode_frame(&out[..GECKO_HEADER]).is_none());

        // 重组：同一 msgID 的 3 片按序补齐后才交付整包。
        let g = GeckoState::new(512, 1200).unwrap();
        let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let mk = |idx: u8, total: u8| FrameHeader {
            pad_len: 0,
            msg_id: 9,
            chunk_idx: idx,
            total_chunks: total,
        };
        assert!(g.accept_chunk(addr, mk(0, 3), b"aa").is_none());
        assert!(g.accept_chunk(addr, mk(2, 3), b"cc").is_none());
        let out = g.accept_chunk(addr, mk(1, 3), b"bb").unwrap();
        assert_eq!(out, b"aabbcc");
        // 重复分片与不一致的 totalChunks 均丢弃。
        let g2 = GeckoState::new(512, 1200).unwrap();
        assert!(g2.accept_chunk(addr, mk(0, 3), b"aa").is_none());
        assert!(g2.accept_chunk(addr, mk(0, 3), b"aa").is_none());
        assert!(g2.accept_chunk(addr, mk(0, 2), b"zz").is_none());
        // 运行期范围校验（`min>0 && min<=max && max<=2048`）。
        assert!(GeckoState::new(0, 1200).unwrap().min_pkt == 512);
        assert!(GeckoState::new(700, 512).is_err());
        assert!(GeckoState::new(100, 2049).is_err());
    }

    #[test]
    fn parse_range_string_official_forms() {
        // 整串整数
        assert_eq!(parse_range_string("123"), Some((123, 123)));
        assert_eq!(parse_range_string("-5"), Some((-5, -5)));
        // 空串 → (0,0)
        assert_eq!(parse_range_string(""), Some((0, 0)));
        // 普通区间
        assert_eq!(parse_range_string("1-2"), Some((1, 2)));
        assert_eq!(parse_range_string("10-20"), Some((10, 20)));
        // 负数区间：`-114-514` → (-114,514)；`-1919--810` → (-1919,-810)
        assert_eq!(parse_range_string("-114-514"), Some((-114, 514)));
        assert_eq!(parse_range_string("-1919--810"), Some((-1919, -810)));
        // 非法形态
        assert_eq!(parse_range_string("abc"), None);
        assert_eq!(parse_range_string("1-a"), None);
        assert_eq!(parse_range_string("a-b"), None);
        assert_eq!(parse_range_string("-abc"), None);
        assert_eq!(parse_range_string("1-2-3"), None);
    }

    #[test]
    fn int32_range_string_and_integer_matrix() {
        // 字符串区间
        assert_eq!(int32_range(&serde_json::json!("1-2")).unwrap(), (1, 2));
        // ensureOrder：左大于右时交换
        assert_eq!(int32_range(&serde_json::json!("2-1")).unwrap(), (1, 2));
        assert_eq!(int32_range(&serde_json::json!("5")).unwrap(), (5, 5));
        assert_eq!(int32_range(&serde_json::json!("")).unwrap(), (0, 0));
        assert_eq!(
            int32_range(&serde_json::json!("-114-514")).unwrap(),
            (-114, 514)
        );

        // 裸整数
        assert_eq!(int32_range(&serde_json::json!(42)).unwrap(), (42, 42));
        assert_eq!(int32_range(&serde_json::json!(-7)).unwrap(), (-7, -7));
        // i32 边界合法
        assert_eq!(
            int32_range(&serde_json::json!(2_147_483_647)).unwrap(),
            (2_147_483_647, 2_147_483_647)
        );
        assert_eq!(
            int32_range(&serde_json::json!(-2_147_483_648)).unwrap(),
            (-2_147_483_648, -2_147_483_648)
        );
        // 超出 i32 范围 → 错误（显式 i64，避免 json! 推断成 i32 编译期溢出）
        assert!(int32_range(&serde_json::json!(2_147_483_648_i64)).is_err());
        assert!(int32_range(&serde_json::json!(-2_147_483_649_i64)).is_err());
        // 非字符串/整数类型 → 错误
        assert!(int32_range(&serde_json::json!({"a": 1})).is_err());
        assert!(int32_range(&serde_json::json!([1, 2])).is_err());
        assert!(int32_range(&serde_json::json!(1.5)).is_err());
        assert!(int32_range(&serde_json::json!(true)).is_err());
        assert!(int32_range(&serde_json::json!(null)).is_err());
        // 坏字符串 → 错误
        assert!(int32_range(&serde_json::json!("abc")).is_err());
        assert!(int32_range(&serde_json::json!("1-a")).is_err());
    }

    #[test]
    fn layers_from_chain_dispatches_skips_and_propagates() {
        // 空链返回空层列表。
        assert!(layers_from_chain(&[]).unwrap().is_empty());

        // 未知 kind 静默跳过（`_ => {}`）。
        let unknown = vec![crate::config::MaskEntry {
            kind: "not-a-layer".to_string(),
            settings: None,
        }];
        assert!(layers_from_chain(&unknown).unwrap().is_empty());

        // salamander 合法配置建层。
        let chain = vec![crate::config::MaskEntry {
            kind: "salamander".to_string(),
            settings: Some(serde_json::json!({"password": "secret-pw"})),
        }];
        let layers = layers_from_chain(&chain).unwrap();
        assert_eq!(layers.len(), 1);
        assert!(matches!(layers[0], UdpLayer::Salamander(_)));

        // 已知层与未知层混合：未知跳过，已知层按原顺序保留。
        let mixed = vec![
            crate::config::MaskEntry {
                kind: "salamander".to_string(),
                settings: Some(serde_json::json!({"password": "a"})),
            },
            crate::config::MaskEntry {
                kind: "zzz".to_string(),
                settings: None,
            },
            crate::config::MaskEntry {
                kind: "salamander".to_string(),
                settings: Some(serde_json::json!({"password": "b"})),
            },
        ];
        let layers = layers_from_chain(&mixed).unwrap();
        assert_eq!(layers.len(), 2);
        assert!(layers.iter().all(|l| matches!(l, UdpLayer::Salamander(_))));

        // salamander gecko 非法范围错误向上传播。
        let bad = vec![crate::config::MaskEntry {
            kind: "salamander".to_string(),
            settings: Some(serde_json::json!({"packetSize": "1-99999"})),
        }];
        let err = layers_from_chain(&bad).unwrap_err();
        assert!(
            err.contains("gecko: invalid min/max packet size"),
            "实际报错：{err}"
        );
    }

    #[test]
    fn udp_state_key_is_socket_addr_display() {
        let v4: std::net::SocketAddr = "127.0.0.1:5353".parse().unwrap();
        assert_eq!(udp_state_key(v4), "127.0.0.1:5353");
        let v6: std::net::SocketAddr = "[::1]:53".parse().unwrap();
        assert_eq!(udp_state_key(v6), "[::1]:53");
    }
}

#[cfg(test)]
mod finalmask_gecko_random_gap_tests {
    use super::*;

    #[test]
    fn rand_intn_small_bounds_are_safe_and_in_range() {
        // n<=1 直接返回 0，避免取模 0。
        assert_eq!(rand_intn(0), 0);
        assert_eq!(rand_intn(1), 0);
        for _ in 0..200 {
            let v = rand_intn(2);
            assert!((0..=1).contains(&v), "{}", v);
        }
        for _ in 0..300 {
            let v = rand_intn(100);
            assert!(v < 100, "{}", v);
        }
    }

    #[test]
    fn gecko_random_chunks_stays_within_min_max() {
        let st = GeckoState::new(100, 200).expect("合法 gecko 配置");
        for _ in 0..200 {
            let n = st.random_chunks();
            assert!((GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&n), "{}", n);
        }
    }

    #[test]
    fn gecko_random_pad_len_ranges_and_oversized_returns_zero() {
        let st = GeckoState::new(100, 200).expect("合法 gecko 配置");
        // chunk_len=10：base=8+5+10=23，lo=max(100,23)=100，
        // 填充落在 [100-23, 200-23]=[77,177]。
        for _ in 0..200 {
            let p = st.random_pad_len(10);
            assert!((77..=177).contains(&p), "{}", p);
        }
        // base 恰好等于 max_pkt：span=1，rand_intn(1)=0，填充为 0。
        assert_eq!(st.random_pad_len(187), 0);
        // chunk 过大使 base 超过 max_pkt：无法填充，返回 0。
        assert_eq!(st.random_pad_len(100_000), 0);
    }
}
