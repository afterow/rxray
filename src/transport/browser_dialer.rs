//! 浏览器拨号器（`XRAY_BROWSER_DIALER`），参照 xray-core 的
//! `transport/internet/browser_dialer`：本机起一个极简 HTTP 服务，
//! 页面里的浏览器主动连回 `/websocket?token=<uuid>`，随后每条出站拨号都变成
//! 一条 task JSON 交给浏览器代拨（WS / GET 流式 / 其它方法带 body）。
//!
//! 与官方对齐的点：
//! - 地址来自环境变量 `XRAY_BROWSER_DIALER`，空值即关闭；
//! - token 是随机 UUIDv4，`/websocket` 上校验，不一致只返回 200 空响应；
//! - 页面本身内嵌同一个 token（官方用 `bytes.ReplaceAll(webpage, "csrfToken", token)`）；
//! - task 形状 `{method,url,extra,streamResponse}`，WS 的 `extra.protocol` 是
//!   base64url（无填充）的早期数据，GET/POST 的 `extra` 是
//!   `{referrer,headers,cookies}`；
//! - 浏览器回 `"ok"` 表示握手成功（`fail` 或其它文本即失败），
//!   流模式下后续消息是双向二进制直传。
//!
//! 与官方的差别（已在 `docs/未对齐清单.md` 记录）：官方在 `Reload()` 里跟随
//! 环境变量变更重启服务；这里只读一次启动期快照。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const MAX_HEAD: usize = 16 * 1024;

/// 官方 `dialer.html` 的等价页面：握手成功后按 task 分派，`csrfToken` 由服务端替换。
const PAGE: &str = r#"<!DOCTYPE html>
<html>
<head>
	<title>Browser Dialer</title>
	<link rel="icon" href="data:">
</head>
<body>
	<script>
		"use strict";
		let url = "ws://" + window.location.host + "/websocket?token=csrfToken";
		let clientIdleCount = 0;

		function prepareRequestInit(extra) {
			const requestInit = {};
			if (extra && extra.referrer) {
				try {
					const referrer = new URL(extra.referrer);
					requestInit.referrer = referrer.pathname + referrer.search + referrer.hash;
					requestInit.referrerPolicy = "unsafe-url";
				} catch (e) {}
			}
			if (extra && extra.headers) {
				requestInit.headers = extra.headers;
			}
			if (extra && extra.cookies) {
				requestInit.credentials = 'include';
			}
			return requestInit;
		}

		function setCookiesFromTask(task) {
			if (!task.extra || !task.extra.cookies) return;
			const u = new URL(task.url);
			for (const [name, value] of Object.entries(task.extra.cookies)) {
				document.cookie = encodeURIComponent(name) + '=' + encodeURIComponent(value) + '; path=' + u.pathname;
			}
		}

		function clearCookiesFromTask(task) {
			if (!task.extra || !task.extra.cookies) return;
			const u = new URL(task.url);
			for (const [name] of Object.entries(task.extra.cookies)) {
				document.cookie = encodeURIComponent(name) + '=; path=' + u.pathname + '; Max-Age=0';
			}
		}

		let check = function () {
			if (clientIdleCount > 0) return;
			clientIdleCount += 1;
			let ws = new WebSocket(url);
			ws.binaryType = "arraybuffer";
			ws.onmessage = function (event) {
				clientIdleCount -= 1;
				let task = JSON.parse(event.data);
				if (task.method == "WS") {
					const wss = new WebSocket(task.url, task.extra && task.extra.protocol || undefined);
					wss.binaryType = "arraybuffer";
					let opened = false;
					ws.onmessage = function (event) { wss.send(event.data) };
					wss.onopen = function (event) { opened = true; ws.send("ok") };
					wss.onmessage = function (event) { ws.send(event.data) };
					wss.onclose = function (event) { ws.close() };
					wss.onerror = function (event) { if (!opened) ws.send("fail"); wss.close() };
					ws.onclose = function (event) { wss.close() };
				} else if (task.method == "GET" && task.streamResponse) {
					(async () => {
						const requestInit = prepareRequestInit(task.extra);
						ws.send("ok");
						const controller = new AbortController();
						let reader = null;
						ws.onclose = function (event) {
							try { reader && reader.cancel() } catch (e) {}
							try { controller.abort() } catch (e) {}
						};
						try {
							requestInit.signal = controller.signal;
							setCookiesFromTask(task);
							const response = await fetch(task.url, requestInit);
							clearCookiesFromTask(task);
							reader = (await response.body).getReader();
							while (true) {
								const { done, value } = await reader.read();
								if (value) ws.send(value);
								if (done) break;
							}
						} finally {
							ws.close();
						}
					})();
				} else if (!task.streamResponse) {
					const requestInit = prepareRequestInit(task.extra);
					requestInit.method = task.method;
					ws.send("ok");
					ws.onmessage = async (event) => {
						try {
							if (event.data.byteLength > 0) requestInit.body = event.data;
							setCookiesFromTask(task);
							const response = await fetch(task.url, requestInit);
							clearCookiesFromTask(task);
							ws.send(response.ok ? "ok" : "fail");
						} catch (e) {
							ws.send("fail");
						} finally {
							ws.close();
						}
					};
				} else {
					ws.close();
				}
				check();
			};
			ws.onerror = function (event) { ws.close() };
		};
		let checkTask = setInterval(check, 1000);
	</script>
</body>
</html>
"#;

struct DialerState {
    token: String,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Conn<TcpStream>>>,
}

static STATE: OnceLock<DialerState> = OnceLock::new();

/// 与官方 `HasBrowserDialer()` 等价：只有地址非空且服务已起时为真。
pub fn active() -> bool {
    STATE.get().is_some()
}

/// 启动期读取 `XRAY_BROWSER_DIALER`（官方在 `Reload()` 里做，这里只做一次）。
pub fn init_from_env() {
    let addr = std::env::var("XRAY_BROWSER_DIALER").unwrap_or_default();
    if addr.is_empty() || STATE.get().is_some() {
        return;
    }
    let token = new_token();
    let (tx, rx) = mpsc::unbounded_channel();
    if STATE
        .set(DialerState {
            token: token.clone(),
            rx: tokio::sync::Mutex::new(rx),
        })
        .is_err()
    {
        return;
    }
    tokio::spawn(async move {
        if let Err(e) = serve(addr, token, tx).await {
            eprintln!("rxray: browser dialer: {e}");
        }
    });
}

fn new_token() -> String {
    use rand::RngCore;
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    // RFC 4122 version 4 + variant 10xx，与官方 `uuid.New()` 一致。
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    crate::gencmd::fmt_uuid(&raw)
}

async fn serve(
    addr: String,
    token: String,
    tx: mpsc::UnboundedSender<Conn<TcpStream>>,
) -> io::Result<()> {
    let lis = TcpListener::bind(&addr).await?;
    loop {
        let (sock, _peer) = match lis.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("rxray: browser dialer accept: {e}");
                continue;
            }
        };
        let token = token.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(sock, token, tx).await {
                if e.kind() != io::ErrorKind::UnexpectedEof {
                    eprintln!("rxray: browser dialer conn: {e}");
                }
            }
        });
    }
}

async fn handle_conn(
    mut sock: TcpStream,
    token: String,
    tx: mpsc::UnboundedSender<Conn<TcpStream>>,
) -> io::Result<()> {
    let (head, leftover) = read_head(&mut sock).await?;
    let first = head.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let _method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };

    if path == "/websocket" {
        let got = query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == "token")
            .map(|(_, v)| v)
            .unwrap_or("");
        if got != token {
            // 官方在 token 不匹配时既不升级也不写内容，Go 侧补 200 空响应。
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        }
        let key = header_value(&head, "sec-websocket-key").unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nAccess-Control-Allow-Origin: *\r\n\r\n",
            ws_accept_key(&key)
        );
        sock.write_all(resp.as_bytes()).await?;
        sock.flush().await?;
        let conn = Conn::new(sock, false, leftover);
        let _ = tx.send(conn);
        return Ok(());
    }

    let page = PAGE.replace("csrfToken", &token);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        page.len(),
        page
    );
    sock.write_all(resp.as_bytes()).await?;
    sock.flush().await?;
    Ok(())
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = find_crlfcrlf(&buf) {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "browser dialer: request head too large",
            ));
        }
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "browser dialer: eof in request head",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_value(head: &str, name: &str) -> Option<String> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn ws_accept_key(key: &str) -> String {
    const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut data = key.as_bytes().to_vec();
    data.extend_from_slice(GUID);
    base64_std(&sha1(&data))
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn base64_std(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 3) / 3 * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn base64url_raw(data: &[u8]) -> String {
    base64_std(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

// ---------------------------------------------------------------------------
// 帧层：服务端视角（本机→浏览器不带掩码，浏览器→本机带掩码）。
// ---------------------------------------------------------------------------

struct FrameState {
    opcode: u8,
    fin: bool,
    need: usize,
    mask: Option<[u8; 4]>,
    payload: Vec<u8>,
}

/// 浏览器侧的 WS 连接：写二进制帧承载载荷，读侧区分文本控制帧与二进制数据帧。
pub struct Conn<S = TcpStream> {
    inner: S,
    inbuf: Vec<u8>,
    frame: Option<FrameState>,
    ready: VecDeque<(u8, Vec<u8>)>,
    msg_opcode: u8,
    msg_buf: Vec<u8>,
    pending: VecDeque<u8>,
    eof: bool,
    outbuf: Vec<u8>,
    out_off: usize,
}

impl<S> Conn<S> {
    fn new(inner: S, _mask_writes: bool, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            inbuf: leftover,
            frame: None,
            ready: VecDeque::new(),
            msg_opcode: 0,
            msg_buf: Vec::new(),
            pending: VecDeque::new(),
            eof: false,
            outbuf: Vec::new(),
            out_off: 0,
        }
    }

    fn queue(&mut self, bytes: &[u8]) {
        if self.out_off > 0 {
            self.outbuf.drain(..self.out_off);
            self.out_off = 0;
        }
        self.outbuf.extend_from_slice(bytes);
    }
}

fn frame_bytes(mask: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    if payload.len() < 126 {
        out.push((if mask { 0x80 } else { 0 }) | payload.len() as u8);
    } else if payload.len() <= 0xffff {
        out.push((if mask { 0x80 } else { 0 }) | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push((if mask { 0x80 } else { 0 }) | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let key = [0x37u8, 0x11, 0x5a, 0x2b];
        out.extend_from_slice(&key);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        out.extend_from_slice(payload);
    }
    out
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn drive_outbuf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_off < self.outbuf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.outbuf[self.out_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "browser dialer: write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_off += n,
            }
        }
        self.outbuf.clear();
        self.out_off = 0;
        Poll::Ready(Ok(()))
    }

    /// 解析下一帧：控制帧就地回应，数据帧按 FIN 拼成完整消息返回。
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<(u8, Vec<u8>)>>> {
        loop {
            if let Some(msg) = self.ready.pop_front() {
                return Poll::Ready(Ok(Some(msg)));
            }
            if self.eof {
                return Poll::Ready(Ok(None));
            }
            let mut progressed = false;
            loop {
                if self.frame.is_none() {
                    if self.inbuf.len() < 2 {
                        break;
                    }
                    let b0 = self.inbuf[0];
                    let b1 = self.inbuf[1];
                    let masked = b1 & 0x80 != 0;
                    let len7 = (b1 & 0x7f) as usize;
                    let (len, hdr) = if len7 < 126 {
                        (len7, 2usize)
                    } else if len7 == 126 {
                        if self.inbuf.len() < 4 {
                            break;
                        }
                        (
                            u16::from_be_bytes([self.inbuf[2], self.inbuf[3]]) as usize,
                            4,
                        )
                    } else {
                        if self.inbuf.len() < 10 {
                            break;
                        }
                        let mut l = [0u8; 8];
                        l.copy_from_slice(&self.inbuf[2..10]);
                        (u64::from_be_bytes(l) as usize, 10)
                    };
                    let mask_len = if masked { 4 } else { 0 };
                    if self.inbuf.len() < hdr + mask_len {
                        break;
                    }
                    let mut off = hdr;
                    let mask = if masked {
                        let m = [
                            self.inbuf[off],
                            self.inbuf[off + 1],
                            self.inbuf[off + 2],
                            self.inbuf[off + 3],
                        ];
                        off += 4;
                        Some(m)
                    } else {
                        None
                    };
                    let opcode = b0 & 0x0f;
                    self.inbuf.drain(..off);
                    self.frame = Some(FrameState {
                        opcode,
                        fin: b0 & 0x80 != 0,
                        need: len,
                        mask,
                        payload: Vec::with_capacity(len.min(1 << 20)),
                    });
                    progressed = true;
                }
                let need = match self.frame.as_ref() {
                    Some(f) => f.need,
                    None => break,
                };
                let avail = self.inbuf.len().min(need);
                if avail > 0 {
                    let chunk: Vec<u8> = self.inbuf.drain(..avail).collect();
                    let f = self.frame.as_mut().unwrap();
                    let mask = f.mask;
                    if let Some(key) = mask {
                        let base = f.payload.len();
                        f.payload.extend(
                            chunk
                                .iter()
                                .enumerate()
                                .map(|(i, b)| b ^ key[(base + i) % 4]),
                        );
                    } else {
                        f.payload.extend_from_slice(&chunk);
                    }
                    f.need -= avail;
                    progressed = true;
                }
                let done = matches!(self.frame.as_ref(), Some(f) if f.need == 0);
                if !done {
                    break;
                }
                let f = self.frame.take().unwrap();
                match f.opcode {
                    0x0..=0x2 => {
                        if f.opcode != 0x0 {
                            self.msg_opcode = f.opcode;
                            self.msg_buf.clear();
                        }
                        self.msg_buf.extend_from_slice(&f.payload);
                        if f.fin {
                            let op = self.msg_opcode;
                            let data = std::mem::take(&mut self.msg_buf);
                            self.ready.push_back((op, data));
                        }
                    }
                    0x8 => self.eof = true,
                    0x9 => {
                        let pong = frame_bytes(false, 0xA, &f.payload);
                        self.queue(&pong);
                    }
                    _ => {}
                }
                progressed = true;
            }
            if !progressed {
                // 需要更多字节
            }
            // 解析阶段可能已经凑出完整消息：先交付，再去等新字节，
            // 否则会卡在「消息已在手里却等一个不会到来的读」。
            if let Some(msg) = self.ready.pop_front() {
                return Poll::Ready(Ok(Some(msg)));
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    if self.outbuf.is_empty() {
                        return Poll::Pending;
                    }
                    match self.drive_outbuf(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => return Poll::Pending,
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(None));
                    }
                    self.inbuf.extend_from_slice(rb.filled());
                }
            }
        }
    }

    async fn next_message(&mut self) -> io::Result<(u8, Vec<u8>)>
    where
        S: Unpin,
    {
        std::future::poll_fn(|cx| match self.poll_frame(cx) {
            Poll::Ready(Ok(Some(m))) => Poll::Ready(Ok(m)),
            Poll::Ready(Ok(None)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "browser dialer: connection closed",
            ))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        })
        .await
    }

    async fn write_frame_async(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let frame = frame_bytes(false, opcode, payload);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await
    }

    async fn write_text(&mut self, s: &str) -> io::Result<()> {
        self.write_frame_async(0x1, s.as_bytes()).await
    }

    async fn write_binary_frame(&mut self, p: &[u8]) -> io::Result<()> {
        self.write_frame_async(0x2, p).await
    }

    /// 官方 `CheckOK`：读一条消息，文本必须是 `ok`。
    async fn expect_ok(&mut self) -> io::Result<()> {
        let (op, payload) = self.next_message().await?;
        if op == 0x1 {
            let s = String::from_utf8_lossy(&payload).to_string();
            if s == "ok" {
                return Ok(());
            }
            return Err(io::Error::other(format!("browser dialer: {s}")));
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "browser dialer: expected text reply",
        ))
    }
}

// ---------------------------------------------------------------------------
// task 组装（与官方 `task` / `webSocketExtra` / `httpExtra` 同形）
// ---------------------------------------------------------------------------

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn http_extra_json(headers: &[(String, String)], cookies: &[(String, String)]) -> String {
    let mut referrer = None;
    let mut hs = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("referer") {
            if !v.is_empty() {
                referrer = Some(v.clone());
            }
            continue;
        }
        hs.push((k.clone(), v.clone()));
    }
    let mut parts = Vec::new();
    if let Some(r) = referrer {
        parts.push(format!("\"referrer\":{}", json_str(&r)));
    }
    if !hs.is_empty() {
        let body = hs
            .iter()
            .map(|(k, v)| format!("{}:{}", json_str(k), json_str(v)))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("\"headers\":{{{body}}}"));
    }
    if !cookies.is_empty() {
        let body = cookies
            .iter()
            .map(|(k, v)| format!("{}:{}", json_str(k), json_str(v)))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("\"cookies\":{{{body}}}"));
    }
    format!("{{{}}}", parts.join(","))
}

fn task_json(method: &str, url: &str, extra: &str, stream_response: bool) -> String {
    format!(
        "{{\"method\":{},\"url\":{},\"extra\":{},\"streamResponse\":{}}}",
        json_str(method),
        json_str(url),
        extra,
        if stream_response { "true" } else { "false" }
    )
}

async fn take_conn() -> io::Result<Conn<TcpStream>> {
    let st = STATE
        .get()
        .ok_or_else(|| io::Error::other("browser dialer not enabled"))?;
    let mut guard = st.rx.lock().await;
    guard
        .recv()
        .await
        .ok_or_else(|| io::Error::other("browser dialer: no browser connected"))
}

/// 把握手后的帧层连接交给后台 pump，返回可以直接当字节流用的半双工端。
///
/// 为什么不再手写 `AsyncRead`/`AsyncWrite`：帧写出去时若内核缓冲满，
/// `poll_write` 只能报 `Pending`，而那时调用方传入的 `buf` 已经被编码进
/// `outbuf`，再返回 `Ok(n)` 又没有 waker 会在稍后唤醒它，帧就永久留在缓冲里。
/// 这里改成「duplex + pump」：pump 用标准 `write_all` 推帧，背压由 duplex
/// 自己传递，和 rxray 里 `Xmc` / `Enc` 两个桥接式传输走同一条路子。
fn spawn_pump(conn: Conn<TcpStream>) -> tokio::io::DuplexStream {
    let (side, bridge) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut conn = conn;
        let (mut rd, mut wr) = tokio::io::split(bridge);
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                msg = conn.next_message() => {
                    match msg {
                        Ok((_op, data)) if !data.is_empty() => {
                            if wr.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                n = rd.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if conn.write_binary_frame(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    side
}

/// 官方 `DialWS`：`ed` 是早期数据，按 base64url 无填充放进 `extra.protocol`。
pub async fn dial_ws(uri: &str, ed: &[u8]) -> io::Result<tokio::io::DuplexStream> {
    let extra = if ed.is_empty() {
        "{}".to_string()
    } else {
        format!("{{\"protocol\":{}}}", json_str(&base64url_raw(ed)))
    };
    let task = task_json("WS", uri, &extra, true);
    let mut conn = take_conn().await?;
    conn.write_text(&task).await?;
    conn.expect_ok().await?;
    Ok(spawn_pump(conn))
}

/// 官方 `DialGet`：流式 GET，回复体直接作为字节流。
pub async fn dial_get(
    uri: &str,
    headers: &[(String, String)],
    cookies: &[(String, String)],
) -> io::Result<tokio::io::DuplexStream> {
    let extra = http_extra_json(headers, cookies);
    let task = task_json("GET", uri, &extra, true);
    let mut conn = take_conn().await?;
    conn.write_text(&task).await?;
    conn.expect_ok().await?;
    Ok(spawn_pump(conn))
}

/// 官方 `DialPacket`：非流式请求，一条消息带完整 body，浏览器回 `ok`/`fail`。
pub async fn dial_packet(
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    cookies: &[(String, String)],
    payload: &[u8],
) -> io::Result<()> {
    let extra = http_extra_json(headers, cookies);
    let task = task_json(method, uri, &extra, false);
    let mut conn = take_conn().await?;
    conn.write_text(&task).await?;
    conn.expect_ok().await?;
    conn.write_binary_frame(payload).await?;
    conn.expect_ok().await
}

/// 官方 ws 出站的 URI 组装：`protocol://host[:port]<path>`，
/// host 依次取 `wsSettings.host`、`tlsSettings.serverName`、目标地址；
/// 非默认端口才带端口。
pub fn ws_uri(
    protocol: &str,
    ws_host: Option<&str>,
    server_name: &str,
    server: &str,
    path: &str,
) -> String {
    let (host, port) = match server.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.to_string()),
        None => (server.to_string(), String::new()),
    };
    let host = match ws_host {
        Some(h) if !h.is_empty() => h.to_string(),
        _ if !server_name.is_empty() => server_name.to_string(),
        _ => host,
    };
    let default_port = (protocol == "ws" && port == "80") || (protocol == "wss" && port == "443");
    let authority = if default_port || port.is_empty() {
        host
    } else {
        format!("{host}:{port}")
    };
    let path = if path.is_empty() { "/" } else { path };
    format!("{protocol}://{authority}{path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        frame_bytes(true, opcode, payload)
    }

    #[tokio::test]
    async fn reads_text_and_binary_messages_in_order() {
        let (client, server) = tokio::io::duplex(4096);
        let mut conn = Conn::new(server, false, Vec::new());
        let mut client = client;
        let task = b"{\"method\":\"WS\"}";
        client.write_all(&masked_frame(0x1, task)).await.unwrap();
        client
            .write_all(&masked_frame(0x2, b"payload"))
            .await
            .unwrap();
        let (op, data) = conn.next_message().await.unwrap();
        assert_eq!(op, 0x1);
        assert_eq!(data, task);
        let (op, data) = conn.next_message().await.unwrap();
        assert_eq!(op, 0x2);
        assert_eq!(data, b"payload");
    }

    #[tokio::test]
    async fn fragmented_binary_message_is_reassembled() {
        let (client, server) = tokio::io::duplex(4096);
        let mut conn = Conn::new(server, false, Vec::new());
        let mut client = client;
        let mut first = frame_bytes(true, 0x2, b"abc");
        // 清掉 FIN 位，制造分片首帧。
        first[0] &= 0x7f;
        client.write_all(&first).await.unwrap();
        client.write_all(&masked_frame(0x0, b"def")).await.unwrap();
        let (op, data) = conn.next_message().await.unwrap();
        assert_eq!(op, 0x2);
        assert_eq!(data, b"abcdef");
    }

    #[tokio::test]
    async fn leftover_bytes_from_upgrade_are_kept() {
        let (client, server) = tokio::io::duplex(4096);
        let early = masked_frame(0x1, b"ok");
        let mut conn = Conn::new(server, false, early);
        let mut client = client;
        client
            .write_all(&masked_frame(0x2, b"after"))
            .await
            .unwrap();
        conn.expect_ok().await.unwrap();
        let (_, data) = conn.next_message().await.unwrap();
        assert_eq!(data, b"after");
    }

    #[tokio::test]
    async fn fail_reply_surfaces_as_error_text() {
        let (client, server) = tokio::io::duplex(4096);
        let mut conn = Conn::new(server, false, Vec::new());
        let mut client = client;
        client
            .write_all(&masked_frame(0x1, b"dial failed"))
            .await
            .unwrap();
        let err = conn.expect_ok().await.unwrap_err();
        assert!(err.to_string().contains("dial failed"));
    }

    #[test]
    fn json_escapes_quotes_and_controls() {
        assert_eq!(json_str("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    #[test]
    fn http_extra_pulls_out_referer_and_drops_it_from_headers() {
        let headers = vec![
            ("Referer".to_string(), "https://a.b/c".to_string()),
            ("X-Test".to_string(), "1".to_string()),
        ];
        let extra = http_extra_json(&headers, &[("k".to_string(), "v".to_string())]);
        assert_eq!(
            extra,
            "{\"referrer\":\"https://a.b/c\",\"headers\":{\"X-Test\":\"1\"},\"cookies\":{\"k\":\"v\"}}"
        );
    }

    #[test]
    fn ws_uri_matches_official_host_and_port_rules() {
        assert_eq!(ws_uri("ws", None, "", "1.2.3.4:80", "/x"), "ws://1.2.3.4/x");
        assert_eq!(
            ws_uri(
                "wss",
                Some("cdn.example"),
                "sn.example",
                "1.2.3.4:8443",
                "/x"
            ),
            "wss://cdn.example:8443/x"
        );
        assert_eq!(
            ws_uri("wss", None, "sn.example", "1.2.3.4:8443", ""),
            "wss://sn.example:8443/"
        );
    }

    #[test]
    fn token_is_uuid_v4_shaped() {
        let t = new_token();
        assert_eq!(t.len(), 36);
        assert_eq!(&t[14..15], "4");
    }
}

#[cfg(test)]
mod browser_dialer_encoding_gap_tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn bde_sha1_known_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(b"The quick brown fox jumps over the lazy dog")),
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
        );
        // 56 字节消息填充后跨两个 64 字节块（NIST FIPS 180-2 向量）。
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn bde_base64_std_rfc4648_vectors_and_padding() {
        assert_eq!(base64_std(b""), "");
        assert_eq!(base64_std(b"f"), "Zg==");
        assert_eq!(base64_std(b"fo"), "Zm8=");
        assert_eq!(base64_std(b"foo"), "Zm9v");
        assert_eq!(base64_std(b"foob"), "Zm9vYg==");
        assert_eq!(base64_std(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_std(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_std(b"Man"), "TWFu");
        assert_eq!(base64_std(b"pleasure."), "cGxlYXN1cmUu");
        assert_eq!(base64_std(b"leasure."), "bGVhc3VyZS4=");
    }

    #[test]
    fn bde_base64url_raw_strips_padding_and_urlsafe() {
        assert_eq!(base64url_raw(b"f"), "Zg");
        assert_eq!(base64url_raw(b"fo"), "Zm8");
        assert_eq!(base64url_raw(b"foobar"), "Zm9vYmFy");
        // 0xfb 0xff 0xbf 的标准 base64 是 "+/+/"，URL 安全化后为 "-_-_"。
        assert_eq!(base64url_raw(&[0xfb, 0xff, 0xbf]), "-_-_");
    }

    #[test]
    fn bde_ws_accept_key_rfc6455_vector() {
        // RFC 6455 示例：key 拼接固定 GUID 后 SHA1 再标准 base64。
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        // 空 key 也产出 28 字符（20 字节 SHA1 的标准 base64，含一个填充）。
        let accept = ws_accept_key("");
        assert_eq!(accept.len(), 28);
        assert!(accept.ends_with('='));
    }

    #[test]
    fn bde_header_value_case_insensitive_and_trimmed() {
        let head = "HTTP/1.1 101 Switching Protocols\r\n\
                    Upgrade: websocket\r\n\
                    Connection: Upgrade\r\n\
                    Sec-WebSocket-Accept: abc=\r\n\
                    X-Spaced :  v  \r\n\
                    \r\n";
        assert_eq!(header_value(head, "upgrade"), Some("websocket".to_string()));
        assert_eq!(
            header_value(head, "CONNECTION"),
            Some("Upgrade".to_string())
        );
        assert_eq!(
            header_value(head, "Sec-WebSocket-Accept"),
            Some("abc=".to_string())
        );
        // 头名两侧空白被 trim，值也 trim。
        assert_eq!(header_value(head, "X-Spaced"), Some("v".to_string()));
        // 缺失头返回 None。
        assert_eq!(header_value(head, "X-Missing"), None);
    }

    #[test]
    fn bde_header_value_skips_colonless_lines() {
        // 无冒号的杂行被跳过，后续正常头仍可提取。
        let head = "HTTP/1.1 200 OK\r\nGarbageLine\r\nX-Foo: bar\r\n\r\n";
        assert_eq!(header_value(head, "X-Foo"), Some("bar".to_string()));
        assert_eq!(header_value(head, "GarbageLine"), None);
    }

    #[test]
    fn bde_json_str_escapes_special_chars() {
        assert_eq!(json_str(""), "\"\"");
        assert_eq!(json_str("GET"), "\"GET\"");
        assert_eq!(json_str("a\"b"), r#""a\"b""#);
        assert_eq!(json_str("a\\b"), r#""a\\b""#);
        assert_eq!(json_str("a\nb"), r#""a\nb""#);
        assert_eq!(json_str("a\rb"), r#""a\rb""#);
        assert_eq!(json_str("a\tb"), r#""a\tb""#);
        assert_eq!(json_str("a\x01b"), r#""a\u0001b""#);
        // 非 ASCII 原样保留，不做 \u 转义。
        assert_eq!(json_str("中"), "\"中\"");
    }

    #[test]
    fn bde_task_json_basic_and_stream_flag() {
        let task = task_json("GET", "https://example.com", "{}", false);
        assert_eq!(
            task,
            r#"{"method":"GET","url":"https://example.com","extra":{},"streamResponse":false}"#
        );
        let task = task_json("WS", "wss://example.com/ws", "{\"a\":1}", true);
        assert_eq!(
            task,
            r#"{"method":"WS","url":"wss://example.com/ws","extra":{"a":1},"streamResponse":true}"#
        );
    }

    #[test]
    fn bde_task_json_escapes_method_url_and_keeps_extra_raw() {
        let url = "https://x/?q=\"a\"&b=\\";
        let task = task_json("GET", url, "not-json", false);
        // url 经 json_str 转义后嵌入（用同一转义函数构造期望片段，避免手写反斜杠）。
        let expected_url = json_str(url);
        assert!(task.contains(&format!("\"url\":{expected_url}")), "{task}");
        // extra 为调用方提供的 JSON 片段，原样嵌入、不做转义。
        assert!(task.contains("\"extra\":not-json"), "{task}");
        assert!(task.starts_with("{\"method\":\"GET\""));
        assert!(task.ends_with("\"streamResponse\":false}"));
    }
}
