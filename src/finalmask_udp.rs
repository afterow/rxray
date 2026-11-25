//! `finalmask.udp` 的 `salamander`：每个 UDP 包前置 8 字节随机 salt，载荷与
//! `BLAKE2b-256(PSK || salt)` 的循环密钥流异或（官方 `finalmask/salamander`）。
//!
//! gecko（`packetSize` > 0，分片 + 重组）暂未实现，配置期显式拒绝。

use std::{
    fmt,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use blake2::{
    digest::{consts::U32, Digest},
    Blake2b,
};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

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
pub struct SalamanderMask {
    pub password: String,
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
            return Err("finalmask salamander with packetSize (gecko) is not implemented".to_string());
        }
        Ok(Self { password })
    }
}

/// 官方 `Int32Range.UnmarshalJSON` + `ensureOrder`：字符串 `"1-2"`/`"1"`/`""` 或整数，
/// 其余（对象、数组、小数、超 i32）一律 `Invalid integer range`。
fn int32_range(v: &serde_json::Value) -> Result<(i64, i64), String> {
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
fn parse_range_string(s: &str) -> Option<(i64, i64)> {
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
        s.split_once('-').map(|(a, b)| (a.to_string(), b.to_string()))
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
        let std_sock = std::net::UdpSocket::bind(local)?;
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
            self.state.send(quinn::udp::UdpSockRef::from(&self.io), transmit)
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
                self.state.recv(quinn::udp::UdpSockRef::from(&self.io), bufs, meta)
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

/// 从 `finalmask.udp` 链里取 salamander（返回 PSK）。多份 salamander 以最外层（首个）为准。
pub fn from_mask_chain(chain: &[crate::config::MaskEntry]) -> Option<String> {
    chain
        .iter()
        .find(|e| e.kind == "salamander")
        .and_then(|e| SalamanderMask::from_settings(e.settings.as_ref()).ok())
        .map(|m| m.password)
}

/// 包一层 salamander 混淆的 QUIC socket。
pub struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    ob: Salamander,
}

impl fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderSocket").finish()
    }
}

impl SalamanderSocket {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        password: &str,
    ) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            inner,
            ob: Salamander::new(password.as_bytes())?,
        }))
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(InnerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut out = vec![0u8; transmit.contents.len() + SALT_LEN];
        self.ob.obfuscate(transmit.contents, &mut out);
        let inner = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &out,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        self.inner.try_send(&inner)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = match std::task::ready!(self.inner.poll_recv(cx, bufs, meta)) {
            Ok(n) => n,
            Err(e) => return Poll::Ready(Err(e)),
        };
        for i in 0..n {
            let len = meta[i].len;
            if len <= SALT_LEN {
                meta[i].len = 0;
                continue;
            }
            // 就地解包：salt 在前 8 字节，解密结果整体前移。
            let buf = &mut bufs[i];
            let mut plain = vec![0u8; len - SALT_LEN];
            let got = self.ob.deobfuscate(&buf[..len], &mut plain);
            buf[..got].copy_from_slice(&plain[..got]);
            meta[i].len = got;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

struct InnerPoller {
    inner: Pin<Box<dyn UdpPoller>>,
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":{"from":512,"to":1200}});
        let err = match SalamanderMask::from_settings(Some(&v)) {
            Err(e) => e,
            Ok(_) => panic!("object packetSize must be rejected"),
        };
        assert_eq!(
            err,
            "Invalid integer range, expected either string of form \"1-2\" or plain integer."
        );
        // 字符串形式命中 gecko 分支：范围检查通过，但 rxray 未实现 gecko。
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":"512-1200"});
        let err = match SalamanderMask::from_settings(Some(&v)) {
            Err(e) => e,
            Ok(_) => panic!("gecko must be rejected for now"),
        };
        assert!(err.contains("gecko"));
        // `0-1200`：官方 Build 期 `gecko: invalid min/max packet size`。
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":"0-1200"});
        let err = match SalamanderMask::from_settings(Some(&v)) {
            Err(e) => e,
            Ok(_) => panic!("invalid gecko range must be rejected"),
        };
        assert_eq!(err, "gecko: invalid min/max packet size");
        // `1200-512` 会先排序再判断（From=512 / To=1200）。
        let v: serde_json::Value = serde_json::json!({"password":"pw","packetSize":"1200-512"});
        assert!(SalamanderMask::from_settings(Some(&v)).is_err());
    }
}
