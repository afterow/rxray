//! `finalmask.tcp.xmc`：把代理流伪装成 Minecraft 登录握手 + configuration 状态的自定义
//! payload 包（照抄官方 `xmc/{client.go,server.go,packet_stream.go}`）。
//!
//! 握手在某条 TCP 连接上一次性完成：MC handshake → login start → encryption
//! request/response（密码派生 RSA 的 PKCS#1 v1.5）→ login success → login acknowledged →
//! 启动填充 → configuration 自定义 payload 通道。

use std::sync::Arc;

use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::xmc_crypto::{Cfb8, RsaKey};
use crate::xmc_padding::{self};
use crate::xmc_protocol::{self, FieldReader, McPacket};

pub(crate) const CUSTOM_PAYLOAD_CLIENTBOUND: i32 = 0x01;
pub(crate) const CUSTOM_PAYLOAD_SERVERBOUND: i32 = 0x02;
const CONFIGURATION_KEEPALIVE: i32 = 0x04;
const PACKET_CHANNEL: &str = "xmc:data";
const MAX_PACKET_DATA: usize = 24 * 1024;
const KEEPALIVE_PERIOD: std::time::Duration = std::time::Duration::from_secs(15);

/// 一个 Minecraft 账号档案（客户端随机挑一个登录，服务端按用户名+UUID 查表）。
#[derive(Clone, Debug, PartialEq)]
pub struct LoginProfile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

/// `finalmask.tcp.xmc` 的运行期配置。`key` 在配置期派生后复用。
#[derive(Clone)]
pub struct XmcConfig {
    pub password: String,
    pub hostname: String,
    pub profiles: Vec<LoginProfile>,
    pub key: Arc<RsaKey>,
    /// `protocolVersion` 解析出的行（0/缺省 = 最新）。握手声明、Login Finished 的
    /// session id 与 status 回显都按它走，对齐官方 `protocol_table.go`。
    pub protocol: crate::xmc_protocol::ProtocolVersion,
}

impl std::fmt::Debug for XmcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XmcConfig")
            .field("hostname", &self.hostname)
            .field("profiles", &self.profiles.len())
            .finish()
    }
}

/// 可切换加密层的握手 IO。加密一旦打开，读写各自持有一个 CFB8 状态。
pub struct XmcIo<S> {
    stream: S,
    read_crypt: Option<Cfb8>,
    write_crypt: Option<Cfb8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> XmcIo<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_crypt: None,
            write_crypt: None,
        }
    }

    pub fn enable_crypt(&mut self, secret: &[u8]) {
        self.read_crypt = Some(Cfb8::new(secret, secret));
        self.write_crypt = Some(Cfb8::new(secret, secret));
    }

    /// 握手结束后把「已带加密状态」的读写两半拆出来给 packet stream 用。
    ///
    /// **不能**只取回底层 stream：那样 padding 结束后的 CFB8 状态就丢了，
    /// 后续所有字节都会用错误的密钥流（与官方对端只能对上一半）。
    pub fn into_crypto_halves(
        self,
    ) -> Result<
        (
            CryptoReader<tokio::io::ReadHalf<S>>,
            CryptoWriter<tokio::io::WriteHalf<S>>,
        ),
        String,
    >
    where
        S: AsyncRead + AsyncWrite,
    {
        let read_crypt = self
            .read_crypt
            .ok_or_else(|| "crypto not enabled".to_string())?;
        let write_crypt = self
            .write_crypt
            .ok_or_else(|| "crypto not enabled".to_string())?;
        let (rh, wh) = tokio::io::split(self.stream);
        Ok((
            CryptoReader {
                inner: rh,
                cipher: read_crypt,
            },
            CryptoWriter {
                inner: wh,
                cipher: write_crypt,
                pending: Vec::new(),
                pos: 0,
            },
        ))
    }

    pub async fn read_exact_raw(&mut self, buf: &mut [u8]) -> Result<(), String> {
        self.stream
            .read_exact(buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if let Some(c) = self.read_crypt.as_mut() {
            c.decrypt(buf);
        }
        Ok(())
    }

    pub async fn write_all_raw(&mut self, buf: &mut [u8]) -> Result<(), String> {
        if let Some(c) = self.write_crypt.as_mut() {
            c.encrypt(buf);
        }
        self.stream
            .write_all(buf)
            .await
            .map_err(|e| format!("write: {e}"))?;
        Ok(())
    }

    /// 读一个完整 MC 包（长度头与正文都经过加密层）。
    pub async fn read_packet(&mut self) -> Result<McPacket, String> {
        self.read_packet_with_length().await.map(|(p, _)| p)
    }

    pub async fn read_packet_with_length(&mut self) -> Result<(McPacket, usize), String> {
        // 长度头按字节读，保证解密状态连续。
        let mut value: i32 = 0;
        let mut prefix_length = 0usize;
        for index in 0..5usize {
            let mut byte = [0u8; 1];
            self.read_exact_raw(&mut byte)
                .await
                .map_err(|e| format!("read packet length: read varint: {e}"))?;
            let current = byte[0];
            if index == 4 && current & 0xf0 != 0 {
                return Err("read packet length: read varint: too large".into());
            }
            value |= ((current as i32) & 0x7f) << (7 * index);
            if current & 0x80 == 0 {
                let length = index + 1;
                if length != xmc_protocol::varint_size(value) {
                    return Err("read packet length: read varint: non-canonical encoding".into());
                }
                prefix_length = length;
                break;
            }
        }
        let frame_length = value;
        if frame_length < 1 || frame_length as usize > xmc_protocol::MAX_PACKET_BODY_LENGTH {
            return Err(format!("read packet: bad length: {frame_length}"));
        }
        let mut frame = vec![0u8; frame_length as usize];
        self.read_exact_raw(&mut frame)
            .await
            .map_err(|e| format!("read packet data: {e}"))?;
        let packet = xmc_protocol::decode_packet_body(&frame)?;
        Ok((packet, prefix_length + frame.len()))
    }

    pub async fn write_packet(&mut self, id: i32, fields: &[Vec<u8>]) -> Result<(), String> {
        self.write_packet_with_length(id, fields).await.map(|_| ())
    }

    pub async fn write_packet_with_length(
        &mut self,
        id: i32,
        fields: &[Vec<u8>],
    ) -> Result<usize, String> {
        let frame = xmc_protocol::encode_packet(id, fields)?;
        let len = frame.len();
        let mut frame = frame;
        self.write_all_raw(&mut frame)
            .await
            .map_err(|e| format!("write packet data: {e}"))?;
        Ok(len)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> xmc_padding::PaddingIo for XmcIo<S> {
    async fn pad_read_exact(&mut self, buf: &mut [u8]) -> Result<(), String> {
        self.read_exact_raw(buf).await
    }
    async fn pad_write_all(&mut self, buf: &[u8]) -> Result<(), String> {
        let mut owned = buf.to_vec();
        self.write_all_raw(&mut owned).await
    }
}

impl XmcConfig {
    /// 客户端握手；`remote_port` 用于 MC handshake 包里的 server port。
    pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut XmcIo<S>,
        remote_port: u16,
    ) -> Result<(), String> {
        let protocol_version = self.protocol.number;
        let server_address = self.hostname.clone();
        let mut server_port = 25565u16;
        if remote_port != 0 {
            server_port = remote_port;
        }
        // handshake
        io.write_packet(
            0x00,
            &[
                xmc_protocol::write_varint_field(protocol_version),
                xmc_protocol::field_string(&server_address),
                xmc_protocol::field_ushort(server_port),
                xmc_protocol::write_varint_field(2),
            ],
        )
        .await
        .map_err(|e| format!("write handshake packet: {e}"))?;

        // login start
        let selected = {
            // `thread_rng` 不实现 Send，必须在一个没有 await 的作用域里用完。
            let mut rng = rand::thread_rng();
            self.profiles[rng.gen_range(0..self.profiles.len())].clone()
        };
        io.write_packet(
            0x00,
            &[
                xmc_protocol::field_string(&selected.username),
                xmc_protocol::field_uuid(&selected.uuid),
            ],
        )
        .await
        .map_err(|e| format!("write login start: {e}"))?;

        // encryption request
        let packet = io
            .read_packet()
            .await
            .map_err(|e| format!("read encryption request: {e}"))?;
        if packet.id != 0x01 {
            return Err("bad encrypt request packet id".into());
        }
        let mut r = FieldReader::new(&packet.data);
        let _server_id = r
            .string()
            .map_err(|e| format!("read encryption request fields: {e}"))?;
        let public_key = r
            .bytes()
            .map_err(|e| format!("read encryption request fields: {e}"))?;
        let verify_token = r
            .bytes()
            .map_err(|e| format!("read encryption request fields: {e}"))?;
        let expect = self.key.pkix_public_der();
        if public_key != expect {
            return Err("server public key mismatch".into());
        }
        let (n, e) = RsaKey::parse_pkix_public(&public_key)
            .map_err(|e| format!("parse server public key: {e}"))?;
        let modulus_len = n.to_bytes_be().len();
        if modulus_len != 128 {
            return Err("parse server public key: not rsa".into());
        }

        let mut shared_secret = [0u8; 16];
        {
            let mut rng = rand::thread_rng();
            rng.fill(&mut shared_secret);
        }
        let encrypted_secret = RsaKey::encrypt_with(&n, &e, &shared_secret)
            .map_err(|e| format!("encrypt shared secret: {e}"))?;
        let mut token = verify_token;
        token.extend_from_slice(self.password.as_bytes());
        let encrypted_token = RsaKey::encrypt_with(&n, &e, &token)
            .map_err(|e| format!("encrypt verify token: {e}"))?;

        io.write_packet(
            0x01,
            &[
                xmc_protocol::field_bytes(&encrypted_secret),
                xmc_protocol::field_bytes(&encrypted_token),
            ],
        )
        .await
        .map_err(|e| format!("write encryption response: {e}"))?;

        io.enable_crypt(&shared_secret);

        // login success
        let packet = io
            .read_packet()
            .await
            .map_err(|e| format!("read login finished: {e}"))?;
        if packet.id == 0x00 {
            let mut r = FieldReader::new(&packet.data);
            if let Ok(reason) = r.string() {
                return Err(format!("authentication rejected: {reason}"));
            }
            return Err("authentication rejected".into());
        }
        if packet.id != 0x02 {
            return Err(format!("bad login finished packet id: {}", packet.id));
        }
        let received = read_login_success(&packet, self.protocol.login_finished_session_id)
            .map_err(|e| format!("read login finished fields: {e}"))?;
        if received != selected {
            return Err("login profile mismatch".into());
        }
        let ack_len = io
            .write_packet_with_length(0x03, &[])
            .await
            .map_err(|e| format!("write login acknowledged: {e}"))?;
        let schedule =
            xmc_padding::client_schedule().map_err(|e| format!("select padding profile: {e}"))?;
        xmc_padding::run_schedule(io, true, ack_len, &schedule)
            .await
            .map_err(|e| format!("run startup padding: {e}"))?;
        Ok(())
    }

    /// 服务端握手；返回 (握手结果, 是否需要断开)。
    pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut XmcIo<S>,
        allow_ping: bool,
    ) -> Result<(), String> {
        let packet = io
            .read_packet()
            .await
            .map_err(|e| format!("read handshake packet: {e}"))?;
        if packet.id != 0 {
            return Err("bad handshake packet id".into());
        }
        let mut r = FieldReader::new(&packet.data);
        let _protocol_version = r
            .varint()
            .map_err(|e| format!("read handshake packet: {e}"))?;
        let _server_address = r
            .string()
            .map_err(|e| format!("read handshake packet: {e}"))?;
        let _server_port = r
            .ushort()
            .map_err(|e| format!("read handshake packet: {e}"))?;
        let next_state = r
            .varint()
            .map_err(|e| format!("read handshake packet: {e}"))?;
        match next_state {
            1 => {
                if !allow_ping {
                    return Err("ping".into());
                }
                for _ in 0..2 {
                    let pkt = io
                        .read_packet()
                        .await
                        .map_err(|e| format!("read packet: {e}"))?;
                    match pkt.id {
                        0 => {
                            io.write_packet(
                                0,
                                &[xmc_protocol::field_string(&status_response(self.protocol))],
                            )
                            .await
                            .map_err(|e| format!("write status response: {e}"))?;
                        }
                        1 => {
                            let mut fr = FieldReader::new(&pkt.data);
                            let payload =
                                fr.long().map_err(|e| format!("read ping packet: {e}"))?;
                            io.write_packet(1, &[xmc_protocol::field_long(payload)])
                                .await
                                .map_err(|e| format!("write ping response: {e}"))?;
                        }
                        _ => {}
                    }
                }
                Err("ping".into())
            }
            2 => self.server_login(io).await,
            other => Err(format!("bad handshake packet: bad next state: {other}")),
        }
    }

    async fn server_login<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut XmcIo<S>,
    ) -> Result<(), String> {
        let packet = io
            .read_packet()
            .await
            .map_err(|e| format!("read login start packet: {e}"))?;
        if packet.id != 0 {
            return Err("bad login start packet id".into());
        }
        let mut r = FieldReader::new(&packet.data);
        let username = r
            .string()
            .map_err(|e| format!("read login start packet: {e}"))?;
        let uuid = r
            .uuid()
            .map_err(|e| format!("read login start packet: {e}"))?;
        let profile = self
            .profiles
            .iter()
            .find(|p| p.username == username && p.uuid == uuid)
            .cloned();

        let public_key = self.key.pkix_public_der();
        let mut verify_token = [0u8; 4];
        {
            let mut rng = rand::thread_rng();
            rng.fill(&mut verify_token);
        }
        io.write_packet(
            0x01,
            &[
                xmc_protocol::field_string(""),
                xmc_protocol::field_bytes(&public_key),
                xmc_protocol::field_bytes(&verify_token),
                xmc_protocol::field_boolean(true),
            ],
        )
        .await
        .map_err(|e| format!("write encryption request: {e}"))?;

        let packet = io
            .read_packet()
            .await
            .map_err(|e| format!("read encrypt response: {e}"))?;
        if packet.id != 0x01 {
            return Err("bad encrypt response packet id".into());
        }
        let mut r = FieldReader::new(&packet.data);
        let encrypted_secret = r
            .bytes()
            .map_err(|e| format!("read encrypt response: {e}"))?;
        let encrypted_token = r
            .bytes()
            .map_err(|e| format!("read encrypt response: {e}"))?;
        let shared_secret = self
            .key
            .decrypt_pkcs1(&encrypted_secret)
            .map_err(|e| format!("decrypt shared secret: {e}"))?;
        if shared_secret.len() != 16 {
            return Err(format!("bad shared secret length: {}", shared_secret.len()));
        }
        let decrypted_token = self
            .key
            .decrypt_pkcs1(&encrypted_token)
            .map_err(|e| format!("decrypt verify token: {e}"))?;
        if decrypted_token.len() < 4 || decrypted_token[..4] != verify_token {
            return Err("verify token mismatch".into());
        }
        io.enable_crypt(&shared_secret);

        let received_password = &decrypted_token[4..];
        if !constant_time_eq(received_password, self.password.as_bytes()) {
            let _ = io
                .write_packet(
                    0x00,
                    &[xmc_protocol::field_string(
                        r#"{"type":"translatable","translate":"multiplayer.disconnect.authservers_down"}"#,
                    )],
                )
                .await;
            return Err("bad password".into());
        }
        let profile = match profile {
            Some(p) => p,
            None => {
                let _ = io
                    .write_packet(
                        0x00,
                        &[xmc_protocol::field_string(
                            r#"{"text":"You are not white-listed on this server!"}"#,
                        )],
                    )
                    .await;
                return Err("unknown login profile".into());
            }
        };

        let mut fields = vec![
            xmc_protocol::field_uuid(&profile.uuid),
            xmc_protocol::field_string(&profile.username),
            xmc_protocol::write_varint_field(1),
            xmc_protocol::field_string("textures"),
            xmc_protocol::field_string(&profile.textures_value),
            xmc_protocol::field_boolean(true),
            xmc_protocol::field_string(&profile.textures_signature),
        ];
        // 26.2（776）起 Login Finished 末尾带 connection session id（官方每进程一个）。
        if self.protocol.login_finished_session_id {
            fields.push(xmc_protocol::field_uuid(&server_session_id()));
        }
        io.write_packet(0x02, &fields)
            .await
            .map_err(|e| format!("write login finished: {e}"))?;

        let (pkt, ack_len) = io
            .read_packet_with_length()
            .await
            .map_err(|e| format!("read login acknowledged: {e}"))?;
        if pkt.id != 0x03 {
            return Err(format!("bad login acknowledged packet id: {}", pkt.id));
        }
        if !pkt.data.is_empty() {
            return Err(format!(
                "bad login acknowledged packet data length: {}",
                pkt.data.len()
            ));
        }
        let schedule =
            xmc_padding::server_schedule().map_err(|e| format!("select padding profile: {e}"))?;
        xmc_padding::run_schedule(io, false, ack_len, &schedule)
            .await
            .map_err(|e| format!("run startup padding: {e}"))?;
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn read_login_success(packet: &McPacket, session_id: bool) -> Result<LoginProfile, String> {
    let mut r = FieldReader::new(&packet.data);
    let uuid = r.uuid().map_err(|e| format!("read packet field: {e}"))?;
    let username = r.string().map_err(|e| format!("read packet field: {e}"))?;
    let property_count = r.varint().map_err(|e| format!("read packet field: {e}"))?;
    let property_name = r.string().map_err(|e| format!("read packet field: {e}"))?;
    let value = r.string().map_err(|e| format!("read packet field: {e}"))?;
    let signed = r.boolean().map_err(|e| format!("read packet field: {e}"))?;
    let signature = r.string().map_err(|e| format!("read packet field: {e}"))?;
    if property_count != 1 || property_name != "textures" || !signed {
        return Err("invalid login profile properties".into());
    }
    // 26.2（776）起末尾多一个 connection session id，客户端只是读掉它。
    if session_id {
        r.uuid().map_err(|e| format!("read packet field: {e}"))?;
    }
    Ok(LoginProfile {
        username,
        uuid,
        textures_value: value,
        textures_signature: signature,
    })
}

/// 官方 `serverSessionID`：一个进程只生成一次，客户端只用于自己的遥测。
fn server_session_id() -> [u8; 16] {
    static ID: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();
    *ID.get_or_init(rand::random::<[u8; 16]>)
}

/// 官方 `statusResponse`：描述折叠成字面量、无 sample 列表（空数组会露馅）。
pub fn status_response(version: crate::xmc_protocol::ProtocolVersion) -> String {
    format!(
        r#"{{"description":"A Minecraft Server","players":{{"max":20,"online":0}},"version":{{"name":"{}","protocol":{}}},"enforcesSecureChat":true}}"#,
        version.name, version.number
    )
}

/// 继承 CFB8 解密状态的读半流（每字节推进一次密钥流）。
pub struct CryptoReader<R> {
    inner: R,
    cipher: Cfb8,
}

impl<R: AsyncRead + Unpin> AsyncRead for CryptoReader<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut me.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    me.cipher.decrypt(&mut buf.filled_mut()[before..]);
                }
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

/// 继承 CFB8 加密状态的写半流；写入先加密进内部队列，尽量立刻冲刷。
pub struct CryptoWriter<W> {
    inner: W,
    cipher: Cfb8,
    pending: Vec<u8>,
    pos: usize,
}

impl<W: AsyncWrite + Unpin> CryptoWriter<W> {
    fn try_flush_pending(&mut self, cx: &mut std::task::Context<'_>) -> std::io::Result<()> {
        while self.pos < self.pending.len() {
            match std::pin::Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pos..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                std::task::Poll::Ready(Ok(n)) => self.pos += n,
                std::task::Poll::Ready(Err(e)) => return Err(e),
                std::task::Poll::Pending => break,
            }
        }
        if self.pos == self.pending.len() {
            self.pending.clear();
            self.pos = 0;
        }
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CryptoWriter<W> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        // 已发送的前缀先丢掉，保持 pending 与 pos 的对应关系。
        if me.pos > 0 {
            me.pending.drain(..me.pos);
            me.pos = 0;
        }
        let mut enc = buf.to_vec();
        me.cipher.encrypt(&mut enc);
        me.pending.extend_from_slice(&enc);
        if let Err(e) = me.try_flush_pending(cx) {
            return std::task::Poll::Ready(Err(e));
        }
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        if let Err(e) = me.try_flush_pending(cx) {
            return std::task::Poll::Ready(Err(e));
        }
        if me.pos < me.pending.len() {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        if let Err(e) = me.try_flush_pending(cx) {
            return std::task::Poll::Ready(Err(e));
        }
        std::pin::Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}

/// 握手完成后的代理数据通道：把字节流塞进 configuration 的 custom payload 包。
///
/// 实现方式是一个双向桥：内层 `AsyncRead/AsyncWrite` 被拆成读/写两半，各由一个任务
/// 负责编解码，业务侧拿到的是 `tokio::io::DuplexStream`。
pub fn spawn_packet_stream<R, W>(
    reader: R,
    writer: W,
    is_client: bool,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // 细节：握手完成后的加解密状态在 `XmcIo` 内部，调用方把已解密的读写两半交过来。
    // 读任务也要写（客户端要应答 keepalive），所以 writer 用 Arc<Mutex<>> 共享。
    let (duplex_a, duplex_b) = tokio::io::duplex(256 * 1024);
    let (mut d_read, mut d_write) = tokio::io::split(duplex_b);
    let mut reader = reader;
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let writer_reader_side = writer.clone();
    let writer_writer_side = writer.clone();

    let read_task = tokio::spawn(async move {
        loop {
            match read_packet_async(&mut reader).await {
                Ok(packet) => {
                    if packet.id == remote_custom_payload_id(is_client) {
                        if let Ok(Some(payload)) = parse_custom_payload(&packet) {
                            if payload.is_empty() {
                                continue;
                            }
                            if d_write.write_all(&payload).await.is_err() {
                                return;
                            }
                        }
                    } else if packet.id == CONFIGURATION_KEEPALIVE && is_client {
                        let mut fr = FieldReader::new(&packet.data);
                        if let Ok(id) = fr.long() {
                            let frame = match xmc_protocol::encode_packet(
                                CONFIGURATION_KEEPALIVE,
                                &[xmc_protocol::field_long(id)],
                            ) {
                                Ok(f) => f,
                                Err(_) => return,
                            };
                            let mut w = writer_reader_side.lock().await;
                            if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(_) => return,
            }
        }
    });

    if !is_client {
        let keepalive_writer = writer.clone();
        tokio::spawn(async move {
            let mut id: i64 = 0;
            let mut ticker = tokio::time::interval(KEEPALIVE_PERIOD);
            loop {
                ticker.tick().await;
                id += 1;
                let frame = match xmc_protocol::encode_packet(
                    CONFIGURATION_KEEPALIVE,
                    &[xmc_protocol::field_long(id)],
                ) {
                    Ok(f) => f,
                    Err(_) => return,
                };
                let mut w = keepalive_writer.lock().await;
                if w.write_all(&frame).await.is_err() {
                    return;
                }
                if w.flush().await.is_err() {
                    return;
                }
            }
        });
    }

    let write_task = tokio::spawn(async move {
        // duplex → 内层：按 24KiB 分片写 custom payload。
        let mut buf = vec![0u8; MAX_PACKET_DATA];
        loop {
            let n = match d_read.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let channel = xmc_protocol::field_string(PACKET_CHANNEL);
            let mut payload = Vec::with_capacity(n + 4);
            payload.extend_from_slice(&channel);
            payload.extend_from_slice(&buf[..n]);
            let frame =
                match xmc_protocol::encode_packet(local_custom_payload_id(is_client), &[payload]) {
                    Ok(f) => f,
                    Err(_) => return,
                };
            let mut w = writer_writer_side.lock().await;
            if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                return;
            }
        }
    });

    (duplex_a, read_task, write_task)
}

fn local_custom_payload_id(is_client: bool) -> i32 {
    if is_client {
        CUSTOM_PAYLOAD_SERVERBOUND
    } else {
        CUSTOM_PAYLOAD_CLIENTBOUND
    }
}

fn remote_custom_payload_id(is_client: bool) -> i32 {
    if is_client {
        CUSTOM_PAYLOAD_CLIENTBOUND
    } else {
        CUSTOM_PAYLOAD_SERVERBOUND
    }
}

fn parse_custom_payload(packet: &McPacket) -> Result<Option<Vec<u8>>, String> {
    let mut r = FieldReader::new(&packet.data);
    let channel = r.string()?;
    if channel != PACKET_CHANNEL {
        return Ok(None);
    }
    Ok(Some(r.rest()))
}

async fn read_packet_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<McPacket, String> {
    let (frame, _) = xmc_protocol::read_frame(r, xmc_protocol::MAX_PACKET_BODY_LENGTH).await?;
    xmc_protocol::decode_packet_body(&frame)
}

/// 服务端 keepalive 定时器（官方只在服务端跑）。
pub fn spawn_keepalive<W>(mut writer: W) -> tokio::task::JoinHandle<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut id: i64 = 0;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(KEEPALIVE_PERIOD);
        loop {
            ticker.tick().await;
            id += 1;
            let frame = match xmc_protocol::encode_packet(
                CONFIGURATION_KEEPALIVE,
                &[xmc_protocol::field_long(id)],
            ) {
                Ok(f) => f,
                Err(_) => return,
            };
            if writer.write_all(&frame).await.is_err() {
                return;
            }
        }
    })
}

/// 端到端使用：客户端握手完成后拿到明文 duplex。
///
/// `stream` 是底层 TCP（已由 `Transport` 提供），`remote_port` 填 MC handshake 里的端口。
pub async fn connect(
    stream: Box<dyn crate::tls13_server::AsyncReadWrite + Send>,
    cfg: &XmcConfig,
    remote_host: &str,
    remote_port: u16,
) -> Result<tokio::io::DuplexStream, String> {
    // 官方：`hostname` 为空时用远端地址的主机名填 MC handshake 的 serverAddress。
    let cfg = if cfg.hostname.is_empty() && !remote_host.is_empty() {
        let mut c = cfg.clone();
        c.hostname = remote_host.to_string();
        std::borrow::Cow::Owned(c)
    } else {
        std::borrow::Cow::Borrowed(cfg)
    };
    let mut io = XmcIo::new(stream);
    cfg.client_handshake(&mut io, remote_port).await?;
    let (read_half, write_half) = io.into_crypto_halves()?;
    let (conn, _rt, _wt) = spawn_packet_stream(read_half, write_half, true);
    Ok(conn)
}

/// 服务端侧：握手完成后返回明文 duplex（同时启动 keepalive）。
pub async fn accept(
    stream: Box<dyn crate::tls13_server::AsyncReadWrite + Send>,
    cfg: &XmcConfig,
) -> Result<tokio::io::DuplexStream, String> {
    let mut io = XmcIo::new(stream);
    cfg.server_handshake(&mut io, false).await?;
    let (read_half, write_half) = io.into_crypto_halves()?;
    let (conn, _rt, _wt) = spawn_packet_stream(read_half, write_half, false);
    Ok(conn)
}

#[cfg(test)]
mod extra_tests {
    use super::*;
    use crate::xmc_protocol;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn constant_time_eq_basic_cases() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"same-bytes", b"same-bytes"));
        assert!(!constant_time_eq(b"same-bytes", b"same-bytez"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(!constant_time_eq(b"", b"x"));
    }

    #[test]
    fn custom_payload_ids_swap_by_side() {
        // 客户端发 serverbound、收 clientbound；服务端相反。
        assert_eq!(local_custom_payload_id(true), CUSTOM_PAYLOAD_SERVERBOUND);
        assert_eq!(remote_custom_payload_id(true), CUSTOM_PAYLOAD_CLIENTBOUND);
        assert_eq!(local_custom_payload_id(false), CUSTOM_PAYLOAD_CLIENTBOUND);
        assert_eq!(remote_custom_payload_id(false), CUSTOM_PAYLOAD_SERVERBOUND);
        assert_ne!(CUSTOM_PAYLOAD_CLIENTBOUND, CUSTOM_PAYLOAD_SERVERBOUND);
    }

    fn custom_payload_packet(channel: &str, payload: &[u8]) -> McPacket {
        let mut data = xmc_protocol::field_string(channel);
        data.extend_from_slice(payload);
        McPacket {
            id: CUSTOM_PAYLOAD_CLIENTBOUND,
            data,
        }
    }

    #[test]
    fn parse_custom_payload_extracts_channel_body() {
        let pkt = custom_payload_packet(PACKET_CHANNEL, b"proxied");
        assert_eq!(
            parse_custom_payload(&pkt).unwrap(),
            Some(b"proxied".to_vec())
        );

        // 其它通道整包忽略。
        let pkt = custom_payload_packet("minecraft:brand", b"zzz");
        assert_eq!(parse_custom_payload(&pkt).unwrap(), None);

        // 空 payload 也算空数据，不报错。
        let pkt = custom_payload_packet(PACKET_CHANNEL, b"");
        assert_eq!(parse_custom_payload(&pkt).unwrap(), Some(Vec::new()));

        // 字段本身损坏（长度为负）时报错。
        let broken = McPacket {
            id: CUSTOM_PAYLOAD_CLIENTBOUND,
            data: vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
        };
        assert!(parse_custom_payload(&broken).is_err());
    }

    fn login_success_data(count: i32, name: &str, signed: bool) -> Vec<u8> {
        let mut data = xmc_protocol::field_uuid(&[0xAB; 16]);
        data.extend(xmc_protocol::field_string("Steve"));
        data.push(count as u8); // 0..=2 的 varint 就是单字节
        data.extend(xmc_protocol::field_string(name));
        data.extend(xmc_protocol::field_string("dGV4dHVyZXM="));
        data.extend(xmc_protocol::field_boolean(signed));
        data.extend(xmc_protocol::field_string("c2ln"));
        data
    }

    #[test]
    fn read_login_success_accepts_valid_profile() {
        let pkt = McPacket {
            id: 0x02,
            data: login_success_data(1, "textures", true),
        };
        let p = read_login_success(&pkt, false).unwrap();
        assert_eq!(p.uuid, [0xAB; 16]);
        assert_eq!(p.username, "Steve");
        assert_eq!(p.textures_value, "dGV4dHVyZXM=");
        assert_eq!(p.textures_signature, "c2ln");
    }

    #[test]
    fn read_login_success_rejects_bad_properties() {
        for (count, name, signed) in [
            (0, "textures", true),
            (2, "textures", true),
            (1, "skin", true),
            (1, "textures", false),
        ] {
            let pkt = McPacket {
                id: 0x02,
                data: login_success_data(count, name, signed),
            };
            assert_eq!(
                read_login_success(&pkt, false).unwrap_err(),
                "invalid login profile properties",
                "count={count} name={name} signed={signed}"
            );
        }
        // 字段截断。
        let pkt = McPacket {
            id: 0x02,
            data: vec![0x01],
        };
        assert!(read_login_success(&pkt, false)
            .unwrap_err()
            .starts_with("read packet field"));
    }

    #[test]
    fn status_response_is_valid_json() {
        let body = status_response(crate::xmc_protocol::latest_protocol_version());
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["version"]["protocol"], 777);
        assert_eq!(v["version"]["name"], "26.3");
        assert_eq!(v["players"]["max"], 20);
        assert_eq!(v["enforcesSecureChat"], true);
    }

    #[tokio::test]
    async fn crypto_writer_and_reader_are_inverse() {
        let key = [0x33u8; 16];
        let iv = [0x44u8; 16];
        let plain: Vec<u8> = (0..300usize).map(|i| i as u8).collect();

        let (client, mut server) = tokio::io::duplex(2048);
        let mut w = CryptoWriter {
            inner: client,
            cipher: Cfb8::new(&key, &iv),
            pending: Vec::new(),
            pos: 0,
        };
        w.write_all(&plain).await.unwrap();
        w.flush().await.unwrap();
        drop(w);

        // 对端拿到的是密文，长度不变且与明文不同。
        let mut ct = Vec::new();
        server.read_to_end(&mut ct).await.unwrap();
        assert_eq!(ct.len(), plain.len());
        assert_ne!(ct, plain);

        // 用同一 key/iv 的 CryptoReader 解回来。
        let (mut sink, reader_side) = tokio::io::duplex(2048);
        sink.write_all(&ct).await.unwrap();
        drop(sink);
        let mut r = CryptoReader {
            inner: reader_side,
            cipher: Cfb8::new(&key, &iv),
        };
        let mut got = vec![0u8; plain.len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, plain);
        // 读完之后再读应得到 EOF。
        let mut rest = [0u8; 1];
        assert_eq!(r.read(&mut rest).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn crypto_writer_empty_write_is_zero() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut w = CryptoWriter {
            inner: client,
            cipher: Cfb8::new(&[1u8; 16], &[2u8; 16]),
            pending: Vec::new(),
            pos: 0,
        };
        assert_eq!(w.write(&[]).await.unwrap(), 0);
        w.flush().await.unwrap();
        drop(w);
        let mut all = Vec::new();
        server.read_to_end(&mut all).await.unwrap();
        assert!(all.is_empty(), "空写不应产生任何字节");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_profile(username: &str) -> LoginProfile {
        let mut uuid = [0u8; 16];
        let digest = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(username.as_bytes());
            h.finalize()
        };
        uuid.copy_from_slice(&digest[..16]);
        LoginProfile {
            username: username.to_string(),
            uuid,
            textures_value: "texture-value-".repeat(40),
            textures_signature: "texture-signature-".repeat(24),
        }
    }

    fn test_cfg(password: &str) -> XmcConfig {
        let key = RsaKey::derive(password).unwrap();
        XmcConfig {
            password: password.to_string(),
            hostname: "localhost".into(),
            profiles: vec![test_profile("test_user")],
            key: Arc::new(key),
            protocol: crate::xmc_protocol::latest_protocol_version(),
        }
    }

    #[tokio::test]
    async fn handshake_and_packet_stream_roundtrip() {
        let cfg = Arc::new(test_cfg("super-secure-shared-key-12345"));
        let (a, b) = tokio::io::duplex(64 * 1024);
        let srv_cfg = cfg.clone();
        let srv = tokio::spawn(async move {
            let mut io = XmcIo::new(b);
            srv_cfg.server_handshake(&mut io, false).await.unwrap();
            // 必须走加密半流：padding 结束后的 CFB8 状态要延续到包通道。
            let (r, w) = io.into_crypto_halves().unwrap();
            let (conn, _rt, _wt) = spawn_packet_stream(r, w, false);
            conn
        });
        let cli_cfg = cfg.clone();
        let cli = tokio::spawn(async move {
            let mut io = XmcIo::new(a);
            cli_cfg.client_handshake(&mut io, 25565).await.unwrap();
            let (r, w) = io.into_crypto_halves().unwrap();
            let (conn, _rt, _wt) = spawn_packet_stream(r, w, true);
            conn
        });

        let (mut srv_conn, mut cli_conn) = (srv.await.unwrap(), cli.await.unwrap());
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for i in 0..3u8 {
            cli_conn.write_all(&[i; 1]).await.unwrap();
            let mut got = [0u8; 1];
            srv_conn.read_exact(&mut got).await.unwrap();
            assert_eq!(got[0], i);
        }
        // 再传一段大的（跨 24KiB 分片）。
        let big = vec![0xa5u8; 40 * 1024];
        let big2 = big.clone();
        let srv2 = tokio::spawn(async move {
            let mut got = vec![0u8; 40 * 1024];
            srv_conn.read_exact(&mut got).await.unwrap();
            got
        });
        cli_conn.write_all(&big2).await.unwrap();
        assert_eq!(srv2.await.unwrap(), big);
    }

    #[tokio::test]
    async fn bad_password_is_rejected() {
        let srv_cfg = Arc::new(test_cfg("server-password"));
        let cli_cfg = Arc::new(test_cfg("client-password"));
        let (a, b) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut io = XmcIo::new(b);
            srv_cfg.server_handshake(&mut io, false).await
        });
        let cli = tokio::spawn(async move {
            let mut io = XmcIo::new(a);
            cli_cfg.client_handshake(&mut io, 25565).await
        });
        // 密码不同 → 派生出的 RSA 密钥不同 → 客户端在 Encryption Request 阶段就
        // 判定公钥不匹配（官方同样如此），服务端随后读不到 Encryption Response。
        let srv_res = srv.await.unwrap();
        assert!(srv_res.is_err(), "server must fail: {srv_res:?}");
        let cli_res = cli.await.unwrap();
        assert_eq!(cli_res.unwrap_err(), "server public key mismatch");
    }
}
