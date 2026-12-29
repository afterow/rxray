//! XTLS Vision（`flow: xtls-rprx-vision`）的填充编解码。
//!
//! 线上格式沿用 xray 的 `XtlsPadding` / `XtlsUnpadding`（proxy/proxy.go）：
//!
//! ```text
//! [可选：用户 UUID 16 字节，每条连接一次]
//! command(u8) | contentLen(u16 BE) | paddingLen(u16 BE) | content | padding
//! ```
//!
//! `command`：0 = 后面还有块，1 = 最后一个填充块（之后转裸流），
//! 2 = 立即裸流。接收方会一直维持块状态机，直到
//! 流回到裸流模式，因此这里与 Go 的 `TrafficState` 字段一一对应。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const CMD_CONTINUE: u8 = 0;
#[allow(dead_code)]
pub const CMD_END: u8 = 1;
#[allow(dead_code)]
pub const CMD_DIRECT: u8 = 2;

const INIT: i64 = -1;

#[derive(Debug)]
pub struct Unpad {
    uuid: [u8; 16],
    /// 消费 5 字节块头时置 5，处理载荷 / 填充时置 0。
    remaining_command: i64,
    current_command: u8,
    remaining_content: i64,
    remaining_padding: i64,
    buf: Vec<u8>,
    /// `CMD_DIRECT` 块结束时置位：对端的下行已是裸流。
    directed: bool,
}

impl Unpad {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            remaining_command: INIT,
            current_command: 0,
            remaining_content: INIT,
            remaining_padding: INIT,
            buf: Vec::new(),
            directed: false,
        }
    }

    fn initial(&self) -> bool {
        self.remaining_command < 0 && self.remaining_content < 0 && self.remaining_padding < 0
    }

    /// 解一个数据块。对应 `XtlsUnpadding`：流处于
    /// "initial" 状态时，只有当前数据块以 16 字节
    /// 用户 UUID（且留得下块头）开头才进入填充模式；否则字节
    /// 原样透传，这正是 `CMD_END` 之后裸数据的走法。
    /// 顺带消费「下行转裸流」这一次边沿。
    pub fn take_directed(&mut self) -> bool {
        std::mem::replace(&mut self.directed, false)
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(self.buf.len());

        if self.initial() {
            let n = self.buf.len().min(16);
            let looks_like_uuid = self.buf.len() >= n && self.buf[..n] == self.uuid[..n];
            if self.buf.len() < 21 && looks_like_uuid {
                // 拆分 UUID 前缀：等头部剩余字节到齐，而不是
                // 把它泄漏到上游（Go 的实现这里会透传）。
                return out;
            }
            if !(self.buf.len() >= 21 && self.buf[..16] == self.uuid[..]) {
                out.append(&mut self.buf);
                return out;
            }
        }
        if self.initial() {
            self.buf.drain(..16);
            self.remaining_command = 5;
        }

        loop {
            if self.buf.is_empty() {
                break;
            }
            if self.remaining_command > 0 {
                let b = self.buf.remove(0);
                match self.remaining_command {
                    5 => self.current_command = b,
                    4 => self.remaining_content = (b as i64) << 8,
                    3 => self.remaining_content |= b as i64,
                    2 => self.remaining_padding = (b as i64) << 8,
                    1 => self.remaining_padding |= b as i64,
                    _ => {}
                }
                self.remaining_command -= 1;
            } else if self.remaining_content > 0 {
                let take = (self.remaining_content as usize).min(self.buf.len());
                out.extend_from_slice(&self.buf[..take]);
                self.buf.drain(..take);
                self.remaining_content -= take as i64;
            } else {
                let take = (self.remaining_padding as usize).min(self.buf.len());
                self.buf.drain(..take);
                self.remaining_padding -= take as i64;
            }
            if self.remaining_command <= 0
                && self.remaining_content <= 0
                && self.remaining_padding <= 0
            {
                if self.current_command == CMD_CONTINUE {
                    self.remaining_command = 5;
                } else {
                    if self.current_command == CMD_DIRECT {
                        self.directed = true;
                    }
                    // 此后都是裸流：回到初始状态。
                    self.remaining_command = INIT;
                    self.remaining_content = INIT;
                    self.remaining_padding = INIT;
                    out.append(&mut self.buf);
                    break;
                }
            }
        }
        out
    }
}

/// 构造一个填充块。`uuid_once` 只在第一个块里发送，
/// 对端据此得知用户 UUID 供自己的解填充器使用。
#[allow(dead_code)]
pub fn pad_block(
    uuid_once: &mut Option<[u8; 16]>,
    command: u8,
    content: &[u8],
    padding_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + padding_len + 21);
    if let Some(uuid) = uuid_once.take() {
        out.extend_from_slice(&uuid);
    }
    out.push(command);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding_len, 0);
    out
}

pub const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
pub const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
pub const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
pub const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// 在 Vision 流中探测内层 TLS 会话，对应 Go 的
/// `TrafficState` + `XtlsFilterTls`。探测只做观察：字节从不
/// 被丢弃或改写，与官方过滤器完全一致。
#[derive(Debug, Clone)]
pub struct VisionState {
    pub is_tls: bool,
    pub is_tls12_or_above: bool,
    pub enable_xtls: bool,
    pub cipher: u16,
    pub number_of_packet_to_filter: i32,
    pub remaining_server_hello: i32,
}

impl Default for VisionState {
    fn default() -> Self {
        Self::new()
    }
}

impl VisionState {
    pub fn new() -> Self {
        Self {
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            number_of_packet_to_filter: 8,
            remaining_server_hello: -1,
        }
    }

    /// 送入一个载荷块。XTLS 资格位翻转时返回 true。
    pub fn filter_tls(&mut self, chunk: &[u8]) -> bool {
        if self.number_of_packet_to_filter <= 0 {
            return false;
        }
        self.number_of_packet_to_filter -= 1;
        let mut flipped = false;
        if chunk.len() >= 6 {
            let head = &chunk[..6];
            if head[..3] == TLS_SERVER_HANDSHAKE_START && head[5] == TLS_HANDSHAKE_SERVER_HELLO {
                self.remaining_server_hello = ((head[3] as i32) << 8 | head[4] as i32) + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if chunk.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_len = chunk[43] as usize;
                    if 44 + session_id_len + 1 < chunk.len() {
                        let cs = &chunk[44 + session_id_len..46 + session_id_len];
                        self.cipher = ((cs[0] as u16) << 8) | cs[1] as u16;
                    }
                }
            } else if head[..2] == TLS_CLIENT_HANDSHAKE_START
                && head[5] == TLS_HANDSHAKE_CLIENT_HELLO
            {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(chunk.len());
            self.remaining_server_hello -= chunk.len() as i32;
            if chunk[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
            {
                if !matches!(self.cipher, 0x1305) {
                    self.enable_xtls = true;
                    flipped = true;
                }
                self.number_of_packet_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.number_of_packet_to_filter = 0;
            }
            return flipped;
        }
        flipped
    }

    pub fn cipher_name(&self) -> String {
        match self.cipher {
            0x1301 => "TLS_AES_128_GCM_SHA256".into(),
            0x1302 => "TLS_AES_256_GCM_SHA384".into(),
            0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
            0x1304 => "TLS_AES_128_CCM_SHA256".into(),
            0x1305 => "TLS_AES_128_CCM_8_SHA256".into(),
            other => format!("old cipher 0x{other:04x}"),
        }
    }
}

/// 解密后的 Vision 载荷里含 `CMD_DIRECT` 块时返回 true。TLS
/// 读任务据此在对端开始发裸字节之前停止解密
/// （该块本身仍会交给解填充器）。
pub fn payload_has_direct(payload: &[u8], uuid: Option<&[u8; 16]>) -> bool {
    // 官方只在 VLESS Vision 的连接上扫这个块（`proxy/vless/outbound` 里的
    // `switchToRaw` 由 vision 开关决定）；没有 uuid 说明这条 TLS 流跟 vision
    // 无关（masque / 普通 vless / fallback 都在这一类），绝不能扫——否则
    // 任意首字节恰好等于 `CMD_DIRECT`、且后 4 字节能拼出合法长度的载荷
    // （例如 h2 里长度 0x02xx 的 DATA 帧）都会被误判成「对端切成裸流」，
    // 之后读任务直接把 TLS 记录密文上交，h2 立刻报 frame with invalid size。
    let Some(uuid) = uuid else {
        return false;
    };
    let mut pos = 0usize;
    if payload.len() >= 16 && payload[..16] == uuid[..] {
        pos = 16;
    }
    loop {
        if payload.len() < pos + 5 {
            return false;
        }
        let command = payload[pos];
        let content = ((payload[pos + 1] as usize) << 8) | payload[pos + 2] as usize;
        let padding = ((payload[pos + 3] as usize) << 8) | payload[pos + 4] as usize;
        let end = pos + 5 + content + padding;
        if end > payload.len() {
            return false;
        }
        if command == CMD_DIRECT {
            return true;
        }
        if command != CMD_CONTINUE {
            return false;
        }
        pos = end;
        if pos == payload.len() {
            return false;
        }
    }
}

/// 对载荷做了 Vision 填充的流做只读封装。
pub struct UnpadReader<S> {
    inner: S,
    unpad: Unpad,
    state: VisionState,
    pending: Vec<u8>,
    /// 对端没要求 vision 时，字节原样透传。
    bypass: bool,
    /// VLESS 的确认字节（`00 00`）会在第一个
    /// 填充块之前随流到达，必须在解填充器看到
    /// 数据块开头的用户 UUID 之前丢掉。
    ack_left: usize,
    /// `rxray: vision detected tls1.3` 每条连接只打印一次。
    xtls_logged: bool,
    /// 与 `Tls13Stream` 共享：置位后读任务改为透传裸字节。
    raw_downlink: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl<S> UnpadReader<S> {
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            unpad: Unpad::new(uuid),
            state: VisionState::new(),
            pending: Vec::new(),
            bypass: false,
            ack_left: 2,
            xtls_logged: false,
            raw_downlink: None,
        }
    }

    /// 服务端方向：不消费响应头那 2 字节（那是下行方向的事），直接
    /// 解客户端上行。官方 vision 客户端首块带 UUID，rxray 自己的
    /// 客户端发裸流；`Unpad::push` 对这两种都自适应。
    pub fn server(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            unpad: Unpad::new(uuid),
            state: VisionState::new(),
            pending: Vec::new(),
            bypass: false,
            ack_left: 0,
            xtls_logged: false,
            raw_downlink: None,
        }
    }

    pub fn raw(inner: S) -> Self {
        Self {
            inner,
            unpad: Unpad::new([0u8; 16]),
            state: VisionState::new(),
            pending: Vec::new(),
            bypass: true,
            ack_left: 0,
            xtls_logged: false,
            raw_downlink: None,
        }
    }

    #[allow(dead_code)]
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// 打开 XTLS 直接拷贝交接：`CMD_DIRECT` 块之后
    /// 共享标志置位，外层 TLS 读方切换到裸字节模式。
    pub fn with_raw_downlink(
        mut self,
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.raw_downlink = Some(flag);
        self
    }

    pub fn state(&self) -> &VisionState {
        &self.state
    }

    /// 把载荷块喂给 TLS 探测器；内层 ServerHello 走
    /// 下行方向，因此两个方向都要观察。
    fn observe(&mut self, chunk: &[u8]) {
        if self.bypass || chunk.is_empty() {
            return;
        }
        let flipped = self.state.filter_tls(chunk);
        if flipped && !self.xtls_logged {
            self.xtls_logged = true;
            eprintln!(
                "rxray: vision detected tls1.3 (xtls-ready), cipher={}",
                self.state.cipher_name()
            );
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UnpadReader<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.bypass {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        loop {
            if !self.pending.is_empty() {
                let take = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending[..take]);
                self.pending.drain(..take);
                return Poll::Ready(Ok(()));
            }
            let mut tmp = vec![0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    let mut chunk = rb.filled().to_vec();
                    while self.ack_left > 0 && !chunk.is_empty() {
                        let take = self.ack_left.min(chunk.len());
                        if chunk[..take].iter().all(|b| *b == 0) {
                            chunk.drain(..take);
                            self.ack_left -= take;
                        } else {
                            self.ack_left = 0;
                        }
                    }
                    if chunk.is_empty() {
                        continue;
                    }
                    let out = self.unpad.push(&chunk);
                    if self.unpad.take_directed() {
                        eprintln!("rxray: vision direct copy engaged (downlink raw)");
                        if let Some(flag) = &self.raw_downlink {
                            flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    self.observe(&out);
                    if std::env::var_os("RXRAY_DBG").is_some() {
                        eprintln!(
                            "CDBG unpad in={} out={} head={:02x?}",
                            chunk.len(),
                            out.len(),
                            &out[..out.len().min(6)]
                        );
                    }
                    if out.is_empty() {
                        continue;
                    }
                    self.pending = out;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UnpadReader<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.observe(buf);
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 没有 uuid（非 vision 流）时一律不扫，避免 h2 帧被误判成 `CMD_DIRECT`。
    #[test]
    fn payload_has_direct_needs_uuid() {
        // 首字节 0x02 = CMD_DIRECT，后两字节 0x02 0x00 让 content=512、padding=0，
        // 总计 517 字节 —— 正是 h2 长度 0x0200 的 DATA 帧开头。
        let mut payload = vec![0u8; 517];
        payload[0] = CMD_DIRECT;
        payload[1] = 0x02;
        payload[2] = 0x00;
        payload[3] = 0x00;
        payload[4] = 0x00;
        assert!(!payload_has_direct(&payload, None));
        let uuid = [7u8; 16];
        let mut with_uuid = uuid.to_vec();
        with_uuid.extend_from_slice(&payload);
        assert!(payload_has_direct(&with_uuid, Some(&uuid)));
    }

    fn server_hello(cipher: [u8; 2], with_tls13: bool) -> Vec<u8> {
        // 真实的 ServerHello 都大于 79 字节；官方解析器需要这么多
        // 空间才能读到 43+sessionIdLen+1 处的 cipher suite。
        let filler = 40usize;
        let ext: [u8; 6] = if with_tls13 {
            [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]
        } else {
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        };
        let hs_len = 2 + 32 + 1 + 2 + 1 + 6 + filler;
        let rec_len = hs_len + 4;
        let mut v = vec![0x16, 0x03, 0x03];
        v.extend_from_slice(&(rec_len as u16).to_be_bytes());
        v.push(0x02);
        v.extend_from_slice(&[(hs_len >> 8) as u8, (hs_len & 0xff) as u8, 0x00]);
        v.extend_from_slice(&[0x03, 0x03]);
        v.extend_from_slice(&[0xa5u8; 32]);
        v.push(0x00);
        v.extend_from_slice(&cipher);
        v.push(0x00);
        v.extend_from_slice(&ext);
        v.extend_from_slice(&vec![0u8; filler]);
        v
    }

    #[test]
    fn tls13_server_hello_enables_xtls() {
        let mut st = VisionState::new();
        let hello = server_hello([0x13, 0x01], true);
        assert!(hello.len() >= 79);
        assert!(st.filter_tls(&hello), "TLS1.3 hello should enable xtls");
        assert!(st.is_tls && st.is_tls12_or_above && st.enable_xtls);
        assert_eq!(st.cipher, 0x1301);
        assert_eq!(st.number_of_packet_to_filter, 0);
    }

    #[test]
    fn tls12_hello_stops_filtering_without_xtls() {
        let mut st = VisionState::new();
        let hello = server_hello([0xc0, 0x2f], false);
        assert!(!st.filter_tls(&hello));
        assert!(st.is_tls && st.is_tls12_or_above);
        assert!(!st.enable_xtls, "TLS1.2 must not enable xtls");
        assert_eq!(st.number_of_packet_to_filter, 0);
    }

    #[test]
    fn ccm8_cipher_is_not_xtls_capable() {
        let mut st = VisionState::new();
        let hello = server_hello([0x13, 0x05], true);
        assert!(
            !st.filter_tls(&hello),
            "TLS_AES_128_CCM_8 must stay filtered"
        );
        assert!(!st.enable_xtls);
        assert_eq!(st.cipher_name(), "TLS_AES_128_CCM_8_SHA256");
    }

    #[test]
    fn client_hello_marks_tls_and_budget_shrinks() {
        let mut st = VisionState::new();
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x20, 0x01];
        hello.extend_from_slice(&[0u8; 32]);
        assert!(!st.filter_tls(&hello));
        assert!(st.is_tls);
        assert_eq!(st.number_of_packet_to_filter, 7);
        // 预算用完后过滤器即失效。
        for _ in 0..7 {
            st.filter_tls(&[0u8; 6]);
        }
        assert_eq!(st.number_of_packet_to_filter, 0);
        assert!(!st.filter_tls(&server_hello([0x13, 0x01], true)));
    }

    fn uuid() -> [u8; 16] {
        [
            0xb2, 0xc3, 0xd4, 0xe5, 0x67, 0x89, 0x4a, 0xbc, 0x8d, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab,
        ]
    }

    #[test]
    fn strips_padded_blocks_until_end() {
        let mut once = Some(uuid());
        let mut wire = Vec::new();
        wire.extend(pad_block(&mut once, CMD_CONTINUE, b"hello", 10));
        wire.extend(pad_block(&mut once, CMD_CONTINUE, b"HTTP/1.1\r\n", 0));
        wire.extend(pad_block(&mut once, CMD_END, b" tail", 3));
        wire.extend_from_slice(b"raw-after-end");

        let mut u = Unpad::new(uuid());
        let out = u.push(&wire);
        assert_eq!(out, b"helloHTTP/1.1\r\n tailraw-after-end");
    }

    #[test]
    fn passthrough_when_not_our_uuid() {
        let mut u = Unpad::new(uuid());
        let out = u.push(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc");
        assert_eq!(out, b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc");
    }

    #[test]
    fn split_chunks_reassemble() {
        let mut once = Some(uuid());
        let block = pad_block(&mut once, CMD_END, b"abcdef", 4);
        let mut u = Unpad::new(uuid());
        assert!(u.push(&block[..10]).is_empty());
        let out = u.push(&block[10..]);
        assert_eq!(out, b"abcdef");
    }

    /// mux 载波下行顺序：2 字节 VLESS 响应头在前，带 uuid 的填充块紧随其后。
    /// 客户端读侧必须先吞掉这 2 字节再解填充，否则 uuid 会被当成 ack 消化掉、
    /// 块头被当成裸流（`socks_udp` + vision 的 xudp 子流会整条读不出来）。
    #[tokio::test]
    async fn mux_carrier_downlink_ack_then_padding() {
        use tokio::io::AsyncReadExt as _;
        let mut once = Some(uuid());
        let block = pad_block(&mut once, CMD_END, b"mux-frame", 3);
        let mut wire = vec![0x00u8, 0x00u8];
        wire.extend_from_slice(&block);
        let mut rd = &wire[..];
        let mut r = UnpadReader::new(&mut rd, uuid());
        let mut out = vec![0u8; 64];
        let n = r.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"mux-frame");
    }

    #[test]
    fn server_reader_does_not_consume_ack_bytes() {
        // `UnpadReader::new` 是客户端读侧：先吞掉服务端响应头的 2 字节；
        // `server` 是服务端读侧：上行首块就是带 UUID 的填充块，一个字节都不能丢。
        assert_eq!(UnpadReader::new(Vec::<u8>::new(), uuid()).ack_left, 2);
        assert_eq!(UnpadReader::server(Vec::<u8>::new(), uuid()).ack_left, 0);
        assert_eq!(UnpadReader::raw(Vec::<u8>::new()).ack_left, 0);

        // 服务端读侧拿到官方 vision 客户端的首块能解出内容；
        // 拿到 rxray 自己的裸流则原样透传（`Unpad::push` 初始态自适应）。
        let mut once = Some(uuid());
        let block = pad_block(&mut once, CMD_END, b"hello", 2);
        let mut u = Unpad::new(uuid());
        assert_eq!(u.push(&block), b"hello");
        let mut u = Unpad::new(uuid());
        assert_eq!(u.push(b"\x08\x00raw-mux-frame"), b"\x08\x00raw-mux-frame");
    }

    #[test]
    fn pad_block_layout_with_uuid() {
        let uuid = [0xABu8; 16];
        let mut once = Some(uuid);
        let out = pad_block(&mut once, CMD_CONTINUE, b"hello", 3);
        // 16(uuid) + 1(cmd) + 2(len) + 2(padding) + 5 + 3
        assert_eq!(out.len(), 29);
        assert_eq!(&out[..16], &uuid);
        assert_eq!(out[16], CMD_CONTINUE);
        assert_eq!(&out[17..19], &5u16.to_be_bytes());
        assert_eq!(&out[19..21], &3u16.to_be_bytes());
        assert_eq!(&out[21..26], b"hello");
        assert_eq!(&out[26..29], &[0u8; 3]);
        // uuid 只随首块发送一次。
        assert!(once.is_none());
        let second = pad_block(&mut once, CMD_END, b"x", 0);
        assert_eq!(second.len(), 6);
        assert_eq!(second[0], CMD_END);
        assert_eq!(&second[1..3], &1u16.to_be_bytes());
        assert_eq!(&second[3..5], &0u16.to_be_bytes());
        assert_eq!(second[5], b'x');
    }

    #[test]
    fn pad_block_without_uuid_and_empty_content() {
        let mut once = None;
        let out = pad_block(&mut once, CMD_DIRECT, b"", 4);
        assert_eq!(out.len(), 1 + 2 + 2 + 4);
        assert_eq!(out[0], CMD_DIRECT);
        assert_eq!(&out[1..3], &0u16.to_be_bytes());
        assert_eq!(&out[3..5], &4u16.to_be_bytes());
        assert_eq!(&out[5..], &[0u8; 4]);
    }

    #[test]
    fn pad_block_length_fields_are_big_endian_u16() {
        let mut once = None;
        let content = vec![0x5Au8; 300];
        let out = pad_block(&mut once, CMD_CONTINUE, &content, 0);
        assert_eq!(out.len(), 5 + 300);
        assert_eq!(&out[1..3], &300u16.to_be_bytes());
        assert_eq!(&out[3..5], &0u16.to_be_bytes());
        assert!(out[5..].iter().all(|b| *b == 0x5A));
    }

    #[test]
    fn cipher_name_maps_tls13_suites() {
        let mut s = VisionState::new();
        let cases = [
            (0x1301u16, "TLS_AES_128_GCM_SHA256"),
            (0x1302, "TLS_AES_256_GCM_SHA384"),
            (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
            (0x1304, "TLS_AES_128_CCM_SHA256"),
            (0x1305, "TLS_AES_128_CCM_8_SHA256"),
        ];
        for (code, name) in cases {
            s.cipher = code;
            assert_eq!(s.cipher_name(), name, "0x{code:04x}");
        }
    }

    #[test]
    fn cipher_name_falls_back_for_legacy_cipher() {
        let mut s = VisionState::new();
        s.cipher = 0xC02F;
        assert_eq!(s.cipher_name(), "old cipher 0xc02f");
        s.cipher = 0;
        assert_eq!(s.cipher_name(), "old cipher 0x0000");
    }

    #[test]
    fn vision_state_new_defaults() {
        let s = VisionState::new();
        assert!(!s.is_tls);
        assert!(!s.is_tls12_or_above);
        assert!(!s.enable_xtls);
        assert_eq!(s.cipher, 0);
        assert_eq!(s.number_of_packet_to_filter, 8);
        assert_eq!(s.remaining_server_hello, -1);
        // Default 与 new 等价。
        let d = VisionState::default();
        assert_eq!(d.number_of_packet_to_filter, 8);
    }
}

#[cfg(test)]
mod vision_block_scan_tests {
    use super::*;

    fn uuid() -> [u8; 16] {
        let mut u = [0u8; 16];
        for (i, b) in u.iter_mut().enumerate() {
            *b = (i as u8) + 1;
        }
        u
    }

    fn block(command: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let mut out = vec![command];
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + padding, 0);
        out
    }

    #[test]
    fn direct_block_with_and_without_uuid_prefix() {
        let u = uuid();
        // 首块带 UUID 前缀，第二块是 CMD_DIRECT。
        let mut with_prefix = u.to_vec();
        with_prefix.extend_from_slice(&block(CMD_CONTINUE, b"ab", 2));
        with_prefix.extend_from_slice(&block(CMD_DIRECT, b"", 0));
        assert!(payload_has_direct(&with_prefix, Some(&u)));
        // 不带 UUID 前缀（后续载荷）同样能扫到。
        let tail = block(CMD_DIRECT, b"", 0);
        assert!(payload_has_direct(&tail, Some(&u)));
        // UUID 不匹配时不认前缀：首字节（UUID 低字节）当 command 解析，链走不通。
        let mut other = u;
        other[0] ^= 0xFF;
        assert!(!payload_has_direct(&with_prefix, Some(&other)));
    }

    #[test]
    fn direct_must_follow_full_continue_chain() {
        let u = uuid();
        let mut good = Vec::new();
        good.extend_from_slice(&block(CMD_CONTINUE, b"x", 1));
        good.extend_from_slice(&block(CMD_CONTINUE, b"yy", 0));
        good.extend_from_slice(&block(CMD_DIRECT, b"", 0));
        assert!(payload_has_direct(&good, Some(&u)));

        // 中间块长度超出载荷 → 不认。
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&[CMD_CONTINUE, 0x00, 0x40, 0x00, 0x00, 1, 2]);
        assert!(!payload_has_direct(&truncated, Some(&u)));

        // 未知命令（CMD_END）遇到底就停止扫描。
        let stopped = block(CMD_END, b"", 0);
        assert!(!payload_has_direct(&stopped, Some(&u)));
    }

    #[test]
    fn empty_or_short_payload_is_false() {
        let u = uuid();
        assert!(!payload_has_direct(b"", Some(&u)));
        assert!(!payload_has_direct(&[CMD_DIRECT, 0, 0], Some(&u)));
        assert!(!payload_has_direct(&block(CMD_CONTINUE, b"", 0), Some(&u)));
        assert!(!payload_has_direct(&block(CMD_DIRECT, b"", 0), None));
    }

    fn server_hello(cipher: u16, supported_versions: Option<usize>) -> Vec<u8> {
        // 记录长度 0x004A → remaining_server_hello = 74 + 5 = 79。
        let mut chunk = vec![0u8; 79];
        chunk[0] = 0x16;
        chunk[1] = 0x03;
        chunk[2] = 0x03;
        chunk[3] = 0x00;
        chunk[4] = 0x4A;
        chunk[5] = 0x02; // ServerHello
        chunk[43] = 0; // session id 长度
        chunk[44] = (cipher >> 8) as u8;
        chunk[45] = cipher as u8;
        if let Some(off) = supported_versions {
            chunk[off..off + TLS13_SUPPORTED_VERSIONS.len()]
                .copy_from_slice(&TLS13_SUPPORTED_VERSIONS);
        }
        chunk
    }

    #[test]
    fn filter_tls_stops_after_eight_chunks() {
        let mut st = VisionState::new();
        assert_eq!(st.number_of_packet_to_filter, 8);
        for _ in 0..8 {
            assert!(!st.filter_tls(b"not a tls record at all"));
        }
        assert_eq!(st.number_of_packet_to_filter, 0);
        // 预算用尽后即使来了真 TLS1.3 ServerHello 也不再翻转。
        let hello = server_hello(0x1301, Some(60));
        assert!(!st.filter_tls(&hello));
        assert!(!st.enable_xtls);
        assert!(!st.is_tls);
    }

    #[test]
    fn server_hello_split_across_chunks_still_detects_tls13() {
        let mut st = VisionState::new();
        let hello = server_hello(0x1301, Some(60));
        // 先喂前 10 字节：认到 ServerHello 头，剩余长度递减。
        assert!(!st.filter_tls(&hello[..10]));
        assert!(st.is_tls);
        assert!(st.is_tls12_or_above);
        assert_eq!(st.remaining_server_hello, 69);
        // 再喂一段带 supported_versions 的载荷 → 翻转 XTLS。
        let mut rest = vec![0u8; 16];
        rest[..6].copy_from_slice(&TLS13_SUPPORTED_VERSIONS);
        assert!(st.filter_tls(&rest));
        assert!(st.enable_xtls);
        assert_eq!(st.number_of_packet_to_filter, 0);
    }

    #[test]
    fn server_hello_without_tls13_stops_filtering_quietly() {
        let mut st = VisionState::new();
        let hello = server_hello(0xC02F, None);
        assert!(!st.filter_tls(&hello));
        assert!(st.is_tls);
        assert!(!st.enable_xtls);
        // 79 字节一次吃完，剩余长度归零 → 之后不再过滤。
        assert_eq!(st.remaining_server_hello, 0);
        assert_eq!(st.number_of_packet_to_filter, 0);
        assert_eq!(st.cipher_name(), "old cipher 0xc02f");
    }

    #[test]
    fn short_server_hello_does_not_read_cipher() {
        let mut st = VisionState::new();
        // 记录长度字段声明 79，但实际只给 40 字节 → 不读 cipher。
        let mut chunk = vec![0x16, 0x03, 0x03, 0x00, 0x4A, 0x02];
        chunk.resize(40, 0);
        assert!(!st.filter_tls(&chunk));
        assert_eq!(st.cipher, 0);
        assert_eq!(st.remaining_server_hello, 79 - 40);
    }
}
