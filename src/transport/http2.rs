//! 基于 HTTP/2 的 XHTTP（传输跑在 TLS/REALITY 上时 xray 会自动
//! 选它：`decideHTTPVersion` 返回 `2`）。分帧仍是与 `xhttp.rs` 相同的
//! `stream-one` 模型：一个 POST，请求体 = 上行，响应体 = 下行，
//! 只是改由 h2 流承载，而不是 h1 分块。

use std::io;

use bytes::Bytes;
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::unbounded_channel;

use crate::xhttp::{
    normalize_path, validate_host, validate_mode_gate, PushError, XhttpConfig, XhttpStream,
};

const CHUNK_MAX: usize = 64 * 1024;

/// 把官方 `h2Params`（`http.HTTP2Config` 原始 JSON，hub.go:559-565）best-effort 应用到
/// h2 crate 服务端 Builder。只映射 h2 0.4 支持的常见字段；未知/非法字段忽略（h2 crate
/// 与 Go net/http 的参数集合不完全一致，精确对齐留待抓包验证）。
fn apply_h2_params(builder: &mut h2::server::Builder, params: &serde_json::Value) {
    let obj = match params.as_object() {
        Some(o) => o,
        None => return,
    };
    let u64 = |key: &str| -> Option<u64> {
        obj.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .and_then(|(_, v)| v.as_u64())
    };
    if let Some(v) = u64("maxConcurrentStreams") {
        builder.max_concurrent_streams(v.min(u32::MAX as u64) as u32);
    }
    if let Some(v) = u64("initialWindowSize") {
        builder.initial_window_size(v.min(u32::MAX as u64) as u32);
    }
    if let Some(v) = u64("maxReadFrameSize") {
        builder.max_frame_size(v.min(u32::MAX as u64) as u32);
    }
    if let Some(v) = u64("maxHeaderListSize") {
        builder.max_header_list_size(v.min(u32::MAX as u64) as u32);
    }
    if let Some(v) = u64("maxUploadBufferPerConnection") {
        builder.max_send_buffer_size(v.min(usize::MAX as u64) as usize);
    }
}

/// 用可选 h2Params 构造 h2 服务端 Builder（调用方再 `.handshake(stream)`）。
fn build_server(h2_params: Option<&serde_json::Value>) -> h2::server::Builder {
    let mut builder = h2::server::Builder::new();
    if let Some(p) = h2_params {
        apply_h2_params(&mut builder, p);
    }
    builder
}

/// 一条复用的 HTTP/2 连接：官方 xray 的 `xmux` 让多个隧道共享一条 h2
/// 会话，每个隧道用自己的流。
pub struct H2Conn {
    send: h2::client::SendRequest<Bytes>,
    alive: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl H2Conn {
    pub async fn handshake<S>(stream: S) -> io::Result<H2Conn>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send, conn) = h2::client::handshake(stream)
            .await
            .map_err(|e| io::Error::other(format!("xhttp/h2: handshake: {e}")))?;
        let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = std::sync::Arc::clone(&alive);
        tokio::spawn(async move {
            let _ = conn.await;
            flag.store(false, std::sync::atomic::Ordering::SeqCst);
        });
        Ok(H2Conn { send, alive })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::SeqCst)
    }
}

pub async fn connect<S>(stream: S, cfg: &XhttpConfig) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    H2Conn::handshake(stream).await?.open_stream_one(cfg)
}

impl H2Conn {
    /// 通用 HTTP/2 单次请求（`masquerade.type: proxy` 的 https 上游走 h2 时用）。
    /// 只支持无请求体的 GET/HEAD 等幂等请求——masquerade 这一侧本来也只转头部。
    pub async fn request(
        &self,
        method: &str,
        uri: &str,
        headers: &[(String, String)],
        req_body: &[u8],
    ) -> io::Result<(u16, Vec<(String, String)>, Vec<u8>)> {
        let mut send_request = self.send.clone();
        let mut b = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(k.as_str(), v.as_str());
        }
        let req = b.body(()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("h2: request: {e}"))
        })?;
        let (resp, mut body) = send_request
            .send_request(req, req_body.is_empty())
            .map_err(|e| io::Error::other(format!("h2: send: {e}")))?;
        if !req_body.is_empty() {
            body.send_data(Bytes::copy_from_slice(req_body), true)
                .map_err(|e| io::Error::other(format!("h2: body: {e}")))?;
        }
        let resp = resp
            .await
            .map_err(|e| io::Error::other(format!("h2: response: {e}")))?;
        let status = resp.status().as_u16();
        let hdrs: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let mut out = Vec::new();
        let mut down = resp.into_body();
        while let Some(chunk) = down.data().await {
            match chunk {
                Ok(data) => {
                    let len = data.len();
                    let _ = down.flow_control().release_capacity(len);
                    out.extend_from_slice(&data);
                }
                Err(e) => return Err(io::Error::other(format!("h2: body: {e}"))),
            }
        }
        Ok((status, hdrs, out))
    }

    pub fn open_stream_one(&self, cfg: &XhttpConfig) -> io::Result<XhttpStream> {
        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        let mut send_request = self.send.clone();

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
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("xhttp/h2: request: {e}"),
            )
        })?;
        if dbg {
            eprintln!("H2DBG request {uri}");
        }

        let (resp, mut body) = send_request
            .send_request(req, false)
            .map_err(|e| io::Error::other(format!("xhttp/h2: send: {e}")))?;

        let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(chunk) = up_rx.recv().await {
                for part in chunk.chunks(CHUNK_MAX) {
                    if body.send_data(Bytes::copy_from_slice(part), false).is_err() {
                        return;
                    }
                }
            }
            let _ = body.send_data(Bytes::new(), true);
        });

        let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let resp = match resp.await {
                Ok(r) => r,
                Err(e) => {
                    if dbg {
                        eprintln!("H2DBG response error {e}");
                    }
                    return;
                }
            };
            if dbg {
                eprintln!("H2DBG status {}", resp.status());
            }
            if resp.status() != http::StatusCode::OK {
                return;
            }
            let mut down = resp.into_body();
            loop {
                match down.data().await {
                    Some(Ok(data)) => {
                        if dbg {
                            eprintln!("H2DBG down {}B", data.len());
                        }
                        let len = data.len();
                        let _ = down.flow_control().release_capacity(len);
                        if down_tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        if dbg {
                            eprintln!("H2DBG down error {e}");
                        }
                        break;
                    }
                    None => {
                        if dbg {
                            eprintln!("H2DBG down eof");
                        }
                        break;
                    }
                }
            }
            #[allow(unreachable_code)]
            while let Some(chunk) = down.data().await {
                match chunk {
                    Ok(data) => {
                        let len = data.len();
                        let _ = down.flow_control().release_capacity(len);
                        if down_tx.send(data.to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        if dbg {
                            eprintln!("H2DBG down error {e}");
                        }
                        break;
                    }
                }
            }
        });

        Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
    }
}

/// 承载 `stream-one` 隧道的一条 h2 流：请求体 = 上行，
/// 响应体 = 下行。
async fn stream_one_stream<F, Fut>(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    trusted: &[String],
    remote: std::net::SocketAddr,
    handler: F,
) where
    F: Fn(XhttpStream, std::net::SocketAddr) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    if req.method() != http::Method::POST {
        let r = http::Response::builder()
            .status(405)
            .body(())
            .unwrap_or_else(|_| http::Response::new(()));
        let _ = respond.send_response(r, true);
        return;
    }
    let resp = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap_or_else(|_| http::Response::new(()));
    let mut body = match respond.send_response(resp, false) {
        Ok(b) => b,
        Err(_) => return,
    };

    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            for part in chunk.chunks(CHUNK_MAX) {
                if body.send_data(Bytes::copy_from_slice(part), false).is_err() {
                    return;
                }
            }
        }
        let _ = body.send_data(Bytes::new(), true);
    });

    // stream-one 每条 h2 stream 一个请求，来源按本 stream 的 header 改写（同 serve_session 口径）。
    let mut headers = std::collections::HashMap::new();
    for (k, v) in req.headers() {
        headers.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
    }
    let peer = crate::xhttp::xff_from_header_map(&headers, trusted, remote);

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let mut req_body = req.into_body();
    tokio::spawn(async move {
        while let Some(chunk) = req_body.data().await {
            match chunk {
                Ok(data) => {
                    let len = data.len();
                    let _ = req_body.flow_control().release_capacity(len);
                    if down_tx.send(data.to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let stream = XhttpStream::from_parts(Some(up_tx), down_rx, None);
    handler(stream, peer).await;
}

/// `stream-one` 的 h2 服务端：连接上的每条流都是一个独立隧道
/// （官方客户端会用一条 h2 会话跑多个隧道）。
pub async fn serve_streams<S, F, Fut>(
    stream: S,
    trusted: std::sync::Arc<Vec<String>>,
    remote: std::net::SocketAddr,
    h2_params: Option<serde_json::Value>,
    handler: F,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(XhttpStream, std::net::SocketAddr) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let mut conn = build_server(h2_params.as_ref())
        .handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("xhttp/h2: handshake: {e}")))?;
    while let Some(accepted) = conn.accept().await {
        let (req, respond) = match accepted {
            Ok(v) => v,
            Err(_) => break,
        };
        if dbg {
            eprintln!("H2DBG server stream {} {}", req.method(), req.uri().path());
        }
        let handler = handler.clone();
        let trusted = trusted.clone();
        tokio::spawn(async move {
            stream_one_stream(req, respond, &trusted, remote, handler).await;
        });
    }
    Ok(())
}

/// XHTTP `packet-up` / `stream-up` 的多流 h2 服务端：每个请求
/// 各自一个任务，会话按路径区分，下行 GET
/// 转成 VLESS 双工流。
pub async fn serve_session<S, F, Fut>(
    stream: S,
    hub: std::sync::Arc<crate::xhttp::XhttpHub>,
    trusted: std::sync::Arc<Vec<String>>,
    remote: std::net::SocketAddr,
    serve: F,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(XhttpStream, std::net::SocketAddr) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let mut conn = build_server(hub.cfg().h2_params.as_ref())
        .handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("xhttp/h2: handshake: {e}")))?;

    while let Some(accepted) = conn.accept().await {
        let (req, respond) = match accepted {
            Ok(v) => v,
            Err(_) => break,
        };
        let hub = hub.clone();
        let trusted = trusted.clone();
        let serve = serve.clone();
        tokio::spawn(async move {
            dispatch(req, respond, hub, trusted, remote, serve, dbg).await;
        });
    }
    Ok(())
}

async fn dispatch<F, Fut>(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    hub: std::sync::Arc<crate::xhttp::XhttpHub>,
    trusted: std::sync::Arc<Vec<String>>,
    remote: std::net::SocketAddr,
    serve: F,
    dbg: bool,
) where
    F: Fn(XhttpStream, std::net::SocketAddr) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let method = req.method().clone();
    let target = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut headers = std::collections::HashMap::new();
    for (k, v) in req.headers() {
        headers.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
    }
    if dbg {
        eprintln!("H2DBG server {method} {target}");
    }
    // 官方 splithttp/hub.go 对每个 h2 stream 的请求头都做一次来源改写。
    let peer = crate::xhttp::xff_from_header_map(&headers, &trusted, remote);

    let reply = |status: u16| {
        http::Response::builder()
            .status(status)
            .body(())
            .unwrap_or_else(|_| http::Response::new(()))
    };
    let reply_headers = |status: u16, hdrs: &[(&str, &str)]| {
        let mut builder = http::Response::builder().status(status);
        for (k, v) in hdrs {
            builder = builder.header(*k, *v);
        }
        builder.body(()).unwrap_or_else(|_| http::Response::new(()))
    };

    // h2 的 `:authority` 即 Host 头；对齐官方 hub.go:98-108 的 host/path 校验。
    let authority = req.uri().host().unwrap_or("");
    if !validate_host(authority, &hub.cfg().host) {
        let _ = respond.send_response(reply(404), true);
        return;
    }
    let path_only = target.split('?').next().unwrap_or("/");
    let want_path = normalize_path(&hub.cfg().path);
    if !path_only.starts_with(&want_path) {
        let _ = respond.send_response(reply(404), true);
        return;
    }

    let (session, seq, _padding) = match hub.cfg().extract_meta(&headers, &target) {
        Some(v) => v,
        None => {
            let _ = respond.send_response(reply(400), true);
            return;
        }
    };

    // mode 门禁对齐官方 hub.go:157-161,202-206,244-248。
    if let Err((status, _msg)) =
        validate_mode_gate(hub.cfg(), &session, seq.as_deref(), method.as_str())
    {
        let _ = respond.send_response(reply(status), true);
        return;
    }

    if seq.is_some() && (method == http::Method::POST || method == http::Method::GET) {
        // packet-up：seq 重组 + 尺寸/序号校验，复用 hub 状态机（与 h1 同源）。
        let carried = matches!(hub.cfg().uplink_placement(), "body" | "auto");
        let mut data = Vec::new();
        if carried {
            let mut body = req.into_body();
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(buf) => {
                        let len = buf.len();
                        let _ = body.flow_control().release_capacity(len);
                        data.extend_from_slice(&buf);
                    }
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
                let _ = respond.send_response(reply(400), true);
                return;
            }
        };
        let limit = hub.cfg().max_post_limit();
        if payload.len() > limit {
            let _ = respond.send_response(reply(413), true);
            return;
        }
        let seq_num: u64 = match seq.as_deref().unwrap_or("").parse() {
            Ok(v) => v,
            Err(_) => {
                let _ = respond.send_response(reply(500), true);
                return;
            }
        };
        if let Err(e) = hub.push_packet(&session, seq_num, payload).await {
            if dbg {
                eprintln!("H2DBG packet push failed: {e:?}");
            }
            let status = match e {
                PushError::QueueTooLarge | PushError::Closed | PushError::ReaderExists => 500,
            };
            let _ = respond.send_response(reply(status), true);
            return;
        }
        if let Ok(mut send) = respond.send_response(reply(200), false) {
            let _ = send.send_data(Bytes::new(), true);
        }
        return;
    }

    if method == http::Method::POST {
        // stream-up：单 reader CAS，同会话重复 POST → 409（upload_queue.go:41-43）。
        if !hub.acquire_stream_reader(&session).await {
            let _ = respond.send_response(reply(409), true);
            return;
        }
        let mut send = match respond.send_response(reply(200), false) {
            Ok(s) => s,
            Err(_) => {
                hub.release_stream_reader(&session).await;
                return;
            }
        };
        let mut body = req.into_body();
        let hub2 = hub.clone();
        let session2 = session.clone();
        tokio::spawn(async move {
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(buf) => {
                        let len = buf.len();
                        let _ = body.flow_control().release_capacity(len);
                        if hub2
                            .push_stream_chunk(&session2, buf.to_vec())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = send.send_data(Bytes::new(), true);
            hub2.release_stream_reader(&session2).await;
            hub2.remove_session(&session2).await;
        });
        return;
    }

    if method == http::Method::GET {
        let up_rx = match hub.open_down(&session).await {
            Some(rx) => rx,
            None => {
                let _ = respond.send_response(reply(409), true);
                return;
            }
        };
        let ct = if hub.cfg().no_sse_header {
            String::new()
        } else {
            "text/event-stream".to_string()
        };
        let pad = hub.cfg().padding_value();
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("cache-control", "no-store"),
            ("x-accel-buffering", "no"),
            ("x-padding", &pad),
        ];
        if !ct.is_empty() {
            hdrs.push(("content-type", &ct));
        }
        let mut send = match respond.send_response(reply_headers(200, &hdrs), false) {
            Ok(s) => s,
            Err(_) => return,
        };
        let (down_tx, mut down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(chunk) = down_rx.recv().await {
                if send.send_data(Bytes::from(chunk), false).is_err() {
                    return;
                }
            }
            let _ = send.send_data(Bytes::new(), true);
        });
        let stream = XhttpStream::from_parts(Some(down_tx), up_rx, None);
        tokio::spawn(serve(stream, peer));
        return;
    }

    let _ = respond.send_response(reply(405), true);
}

/// h2 上的 `packet-up`：一条长 GET 做下行，外加每个包一个 POST 流，
/// 都跑在同一条 h2 连接上。
pub async fn connect_packet_up<S>(
    stream: S,
    cfg: &XhttpConfig,
    session: &str,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    H2Conn::handshake(stream)
        .await?
        .open_packet_up(cfg, session)
}

impl H2Conn {
    pub fn open_packet_up(&self, cfg: &XhttpConfig, session: &str) -> io::Result<XhttpStream> {
        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        let mut send_request = self.send.clone();

        let dl = cfg.download.as_deref().unwrap_or(cfg);
        let (get_uri, get_headers) = dl.http_request(Some(session), None, &[]);
        let mut gb = Request::builder().method("GET").uri(&get_uri);
        for (k, v) in &get_headers {
            gb = gb.header(k, v);
        }
        let get = gb.body(()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("xhttp/h2: get: {e}"))
        })?;
        let (get_resp, _) = send_request
            .send_request(get, true)
            .map_err(|e| io::Error::other(format!("xhttp/h2: get send: {e}")))?;

        let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let resp = match get_resp.await {
                Ok(r) => r,
                Err(e) => {
                    if dbg {
                        eprintln!("H2DBG get error {e}");
                    }
                    return;
                }
            };
            if resp.status() != http::StatusCode::OK {
                return;
            }
            let mut body = resp.into_body();
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(buf) => {
                        let len = buf.len();
                        let _ = body.flow_control().release_capacity(len);
                        if down_tx.send(buf.to_vec()).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });

        let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
        let cfg_for_task = cfg.clone();
        let session_for_task = session.to_string();
        tokio::spawn(async move {
            let mut seq = 0u64;
            let max = cfg_for_task.max_post_bytes();
            let interval = cfg_for_task.min_interval_ms();
            while let Some(chunk) = up_rx.recv().await {
                for piece in chunk.chunks(max) {
                    let chunk = piece.to_vec();
                    let (method, uri, mut headers) = cfg_for_task.http_packet_request(
                        Some(&session_for_task),
                        Some(&seq.to_string()),
                        &chunk,
                    );
                    if matches!(cfg_for_task.uplink_placement(), "body" | "auto") {
                        headers.push((
                            "content-type".to_string(),
                            "application/octet-stream".to_string(),
                        ));
                        headers.push(("content-length".to_string(), chunk.len().to_string()));
                    }
                    let mut b = Request::builder().method(method.as_str()).uri(&uri);
                    for (k, v) in &headers {
                        b = b.header(k, v);
                    }
                    let req = match b.body(()) {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    let (resp, mut send) = match send_request.send_request(req, false) {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    let carries_body = matches!(cfg_for_task.uplink_placement(), "body" | "auto");
                    let data = if carries_body {
                        Bytes::from(chunk)
                    } else {
                        Bytes::new()
                    };
                    if send.send_data(data, true).is_err() {
                        break;
                    }
                    if dbg {
                        if let Ok(r) = resp.await {
                            eprintln!("H2DBG packet status {}", r.status());
                        }
                    } else {
                        let _ = resp.await;
                    }
                    seq += 1;
                    if interval > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(interval)).await;
                    }
                }
            }
            // 保持 h2 会话（连同这条 GET）存活，直到隧道拆除。
            std::mem::forget(send_request);
        });

        Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
    }
}

/// h2 上的 `stream-up`：POST 体承载上行，同一连接上的
/// 第二条流承载下行。
pub async fn connect_stream_up<S>(
    stream: S,
    cfg: &XhttpConfig,
    session: &str,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let (mut send_request, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("xhttp/h2: handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let dl = cfg.download.as_deref().unwrap_or(cfg);
    let (get_uri, get_headers) = dl.http_request(Some(session), None, &[]);
    let mut gb = Request::builder().method("GET").uri(&get_uri);
    for (k, v) in &get_headers {
        gb = gb.header(k, v);
    }
    let get = gb
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("xhttp/h2: get: {e}")))?;
    let (get_resp, _) = send_request
        .send_request(get, true)
        .map_err(|e| io::Error::other(format!("xhttp/h2: get send: {e}")))?;

    let (post_uri, post_headers) = cfg.http_request(Some(session), None, &[]);
    let mut pb = Request::builder().method("POST").uri(&post_uri);
    for (k, v) in &post_headers {
        pb = pb.header(k, v);
    }
    let post = pb
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("xhttp/h2: post: {e}")))?;
    let (post_resp, mut post_send) = send_request
        .send_request(post, false)
        .map_err(|e| io::Error::other(format!("xhttp/h2: post send: {e}")))?;

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let resp = match get_resp.await {
            Ok(r) => r,
            Err(e) => {
                if dbg {
                    eprintln!("H2DBG get resp err {e}");
                }
                return;
            }
        };
        if dbg {
            eprintln!("H2DBG get status {}", resp.status());
        }
        if resp.status() != http::StatusCode::OK {
            return;
        }
        let mut body = resp.into_body();
        while let Some(chunk) = body.data().await {
            match chunk {
                Ok(buf) => {
                    let len = buf.len();
                    let _ = body.flow_control().release_capacity(len);
                    if down_tx.send(buf.to_vec()).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    if dbg {
                        eprintln!("H2DBG dl err {e}");
                    }
                    return;
                }
            }
        }
    });

    // 官方 Go 客户端把 POST 的响应放在独立 goroutine 里消费
    // （`OpenStream` 的 `go func` 分支）。这里必须同样异步：Go 侧 stream-up 的
    // POST handler 要等上行流结束才写响应头，若在上行循环里 await 响应，
    // 第二块之后的数据就发不出去了（表现为官方服务端只解出 vless 头、
    // 后续数据永久停滞）。
    tokio::spawn(async move {
        if let Ok(r) = post_resp.await {
            if dbg {
                eprintln!("H2DBG post status {}", r.status());
            }
        }
    });
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if post_send.send_data(Bytes::from(chunk), false).is_err() {
                return;
            }
        }
        let _ = post_send.send_data(Bytes::new(), true);
        std::mem::forget(send_request);
    });

    Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn local_h2_round_trip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            let _ = serve_streams(
                sock,
                std::sync::Arc::new(Vec::new()),
                peer,
                None,
                |mut s: XhttpStream, _p| async move {
                    let mut buf = [0u8; 32];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let back = format!("echo:{}", String::from_utf8_lossy(&buf[..n]));
                    let _ = s.write_all(back.as_bytes()).await;
                    let _ = s.flush().await;
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                },
            )
            .await;
        });
        let cfg = XhttpConfig {
            path: "/x".into(),
            host: Some("localhost".into()),
            ..Default::default()
        };
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = connect(sock, &cfg).await.unwrap();
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"echo:hello");
    }

    #[test]
    fn h2_params_apply_is_lenient() {
        // 合法对象：常见字段被接受，未知字段忽略，不 panic。
        let mut b = h2::server::Builder::new();
        let ok = serde_json::json!({
            "maxConcurrentStreams": 64,
            "initialWindowSize": 65536,
            "maxReadFrameSize": 16384,
            "maxHeaderListSize": 8192,
            "maxUploadBufferPerConnection": 32768,
            "unknownField": "ignored"
        });
        apply_h2_params(&mut b, &ok);
        // 非对象 / 错误类型 / 空对象：全部 best-effort 忽略，不 panic。
        let mut b2 = h2::server::Builder::new();
        apply_h2_params(&mut b2, &serde_json::json!("bad"));
        apply_h2_params(&mut b2, &serde_json::json!([1, 2]));
        apply_h2_params(
            &mut b2,
            &serde_json::json!({"initialWindowSize": "not-a-number"}),
        );
        apply_h2_params(&mut b2, &serde_json::json!({}));
        // None 走默认 Builder。
        let _ = build_server(None);
    }
}
