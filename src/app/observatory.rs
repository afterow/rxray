//! 出站健康观测与探测。

#![allow(unused_imports)]

use crate::util::lockok::LockOk;
use crate::*;

/// 周期观测各成员时延并写入 `ProxyOut.rtt_ms`（官方 `app/observatory` 的近似：
/// 沙箱没有 raw ICMP 权限，用 TCP connect 时延代替官方 ping）。
///
/// 切片计数（批次 463，对齐官方 `app/observatory/observer.go` 的 `background`）：
/// - `concurrent=false`（默认）：官方先 `sort.Strings`，每个 interval 切片只探一个成员，
///   探完 sleep 一个 interval，跨外层循环按字典序轮询；固定窗口内 alive 行数 ≈ 时长/interval，
///   与成员数无关（两成员 1s/4.6s 官方实测仅 5 行，p1→p2 交替）。
/// - `concurrent=true`（`enableConcurrency`）：一轮并发探全部成员，等齐后只 sleep 一次，
///   每轮每个成员一行，窗口内行数 ≈ (时长/interval) × 成员数；轮内完成顺序不定。
pub(crate) async fn observatory_loop(
    ctx: std::sync::Arc<Ctx>,
    selector: Vec<String>,
    interval: std::time::Duration,
    probe_url: Option<String>,
    concurrent: bool,
) {
    use std::sync::atomic::Ordering;
    let url = probe_url.unwrap_or_else(|| "https://www.google.com/generate_204".to_string());
    loop {
        // 代理出站仍用 TCP 连接近似测 RTT（`leastPing` 依赖 `rtt_ms`）。
        for p in ctx.proxies.iter() {
            if !selector.is_empty() && !selector.iter().any(|s| s == &p.tag) {
                continue;
            }
            let Some(addr) = p.vnexts.first().map(|v| v.server.clone()) else {
                continue;
            };
            let started = std::time::Instant::now();
            let ok = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::net::TcpStream::connect(&addr),
            )
            .await;
            let ms = if ok.is_ok() {
                started.elapsed().as_millis().min(u32::MAX as u128 - 1) as u32
            } else {
                u32::MAX
            };
            p.rtt_ms.store(ms, Ordering::Relaxed);
        }

        // 按 `subjectSelector` 选出全部待探成员（freedom / 代理 / misc 三类）。官方
        // `HandlerSelector.Select` 不区分出站类型，串行时统一按 tag 字典序调度（批次 463）。
        let mut targets: Vec<ObsTarget> = Vec::new();
        if !selector.is_empty() {
            for tag in ctx.freedom_tags.iter() {
                if selector.iter().any(|s| s == tag) {
                    targets.push(ObsTarget::Freedom(tag.clone()));
                }
            }
            for p in ctx.proxies.iter() {
                // socks 出站同时登记在 `proxies`（供路由复用拨号）与 `misc`，探活只按
                // 官方通用出站 handler 走 `misc`（`proxy/socks: …` 那条失败链），否则会多探一次。
                if p.socks_server.is_some() {
                    continue;
                }
                if selector.iter().any(|s| s == &p.tag) {
                    targets.push(ObsTarget::Proxy(p.clone()));
                }
            }
            for (tag, m) in ctx.misc.iter() {
                if selector.iter().any(|s| s == tag) {
                    targets.push(ObsTarget::Misc(tag.clone(), m.clone()));
                }
            }
        }

        if !selector.is_empty() && targets.is_empty() {
            // 官方零匹配时每轮打一条 Warning（`observer.go` 的 `len(outbounds)==0` 分支）。
            crate::log_line(
                LogLevel::Warning,
                &format!(
                    "app/observatory: no outbound matches subjectSelector [{}]",
                    selector.join(" ")
                ),
            );
            tokio::time::sleep(interval).await;
            continue;
        }
        if selector.is_empty() {
            // 官方 `Start` 仅在 subjectSelector 非空时启动 background；rxray 空选择器不探活，
            // 仅维持循环节拍，避免空转。
            tokio::time::sleep(interval).await;
            continue;
        }

        if concurrent {
            // 并发：一轮内所有成员同时探，等齐后只 sleep 一次（官方 EnableConcurrency 分支）。
            let mut tasks = Vec::with_capacity(targets.len());
            for t in targets {
                let url = url.clone();
                tasks.push(tokio::spawn(async move {
                    observatory_probe_one(&t, &url).await;
                }));
            }
            for h in tasks {
                let _ = h.await;
            }
            tokio::time::sleep(interval).await;
        } else {
            // 串行：按 tag 字典序，每个成员探完 sleep 一个 interval（官方默认分支）。
            observatory_sort_targets(&mut targets);
            for t in &targets {
                observatory_probe_one(t, &url).await;
                tokio::time::sleep(interval).await;
            }
        }
    }
}

/// observatory 一轮探活的目标出站（freedom / 代理 / misc 三类内部近似统一调度，批次 463）。
pub(crate) enum ObsTarget {
    Freedom(String),
    Proxy(std::sync::Arc<ProxyOut>),
    Misc(String, MiscOutbound),
}

impl ObsTarget {
    pub(crate) fn tag(&self) -> &str {
        match self {
            ObsTarget::Freedom(t) => t,
            ObsTarget::Proxy(p) => &p.tag,
            ObsTarget::Misc(t, _) => t,
        }
    }
}

/// 串行切片的探测顺序：官方 `sort.Strings(outbounds)` 按 tag 字典序，selector 书写顺序
/// 不影响实际探测顺序（批次 463，官方 T1 乱序 selector 实测排成 p1,p2,p3）。
pub(crate) fn observatory_sort_targets(targets: &mut [ObsTarget]) {
    targets.sort_by(|a, b| a.tag().cmp(b.tag()));
}

/// 探一个目标并按官方格式打 alive/dead 行；代理出站成功时把 HTTP 探活时延写回 `rtt_ms`
/// （批次 452：`leastPing` 按真实 GET 时延选路；探活失败保留 TCP 近似值，避免全 dead 时无解）。
pub(crate) async fn observatory_probe_one(t: &ObsTarget, url: &str) {
    use std::sync::atomic::Ordering;
    let tag = t.tag().to_string();
    let started = std::time::Instant::now();
    let result = match t {
        ObsTarget::Freedom(_) => observatory_http_probe(url).await,
        ObsTarget::Proxy(p) => {
            // 不可达成员上的拨号可能卡很久（`least_ping_route` 会因此超时），整轮探活限 3s。
            match tokio::time::timeout(
                std::time::Duration::from_secs(3),
                observatory_proxy_probe(p, url),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
            }
        }
        ObsTarget::Misc(_, m) => observatory_misc_probe(m.clone(), url, &tag).await,
    };
    match result {
        Ok(()) => {
            let secs = started.elapsed().as_secs_f64();
            if let ObsTarget::Proxy(p) = t {
                p.rtt_ms.store(
                    started.elapsed().as_millis().min(u32::MAX as u128 - 1) as u32,
                    Ordering::Relaxed,
                );
            }
            crate::log_line(
                LogLevel::Info,
                &format!("app/observatory: the outbound {tag} is alive:{secs}"),
            );
        }
        Err(e) => {
            crate::log_line(
                LogLevel::Info,
                &format!(
                    "app/observatory: the outbound {tag} is dead: GET request failed:\
app/observatory: outbound failed to relay connection > Get \"{url}\": {e}"
                ),
            );
        }
    }
}

/// 官方 `observatory.enableConcurrency`（缺省 false）：true 时一轮并发探全部成员，
/// false 时串行切片轮询（批次 463）。
pub(crate) fn observatory_concurrent_enabled(obs: &serde_json::Value) -> bool {
    obs.get("enableConcurrency")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// 代理出站（vless/vmess/trojan/ss）的 observatory 探活（批次 451）：duplex 里跑 `handle`，
/// 自己这端发 GET，失败链补 `app/proxyman/outbound: … > <pkg>: ` 前缀。
pub(crate) async fn observatory_proxy_probe(
    p: &std::sync::Arc<ProxyOut>,
    url: &str,
) -> Result<(), String> {
    let pkg = if p.trojan_password.is_some() {
        "proxy/trojan"
    } else if p.ss_server.is_some() {
        "proxy/shadowsocks"
    } else if p.vmess_security.is_some() {
        "proxy/vmess/outbound"
    } else {
        "proxy/vless/outbound"
    };
    let (authority, host, path) =
        observatory_url_parts(url).ok_or_else(|| "unsupported protocol scheme".to_string())?;
    let port = authority
        .rsplit_once(':')
        .and_then(|(_, pp)| pp.parse::<u16>().ok())
        .unwrap_or(80);
    let v = p.vnexts.first();
    let server = match v
        .map(|v| v.server.clone())
        .or_else(|| p.ss_server.as_ref().map(|s| s.0.clone()))
    {
        Some(s) => s,
        None => return Err(format!("{pkg}: no server")),
    };
    let uuid = v.map(|v| v.uuid).unwrap_or([0u8; 16]);
    let flow = v.map(|v| v.flow.clone()).unwrap_or_default();
    let enc = v.and_then(|v| v.enc.clone());
    let (_a, mut b) = tokio::io::duplex(16 * 1024);
    let mut a = _a;
    let failure: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let f2 = std::sync::Arc::clone(&failure);
    let p2 = p.clone();
    let host_for_conn = host.clone();
    tokio::spawn(async move {
        let req = socks::Request {
            host: host_for_conn,
            port,
            cmd: 1,
            socks4: false,
            user: None,
        };
        let r = handle(
            &mut a,
            &server,
            &uuid,
            &flow,
            req,
            p2.ss.clone(),
            p2.mux_enabled,
            p2.mux_concurrency,
            p2.max_reuse_times,
            "",
            &p2.tag,
            Reply::Silent,
            Vec::new(),
            p2.trojan_password.clone(),
            p2.ss_server.clone(),
            p2.vmess_security,
            p2.vmess_experiments.clone(),
            None,
            enc,
            crate::session::new_id(),
            None,
        )
        .await;
        if let Err(e) = r {
            *f2.lock_ok() = Some(e.to_string());
        }
    });
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    let mut buf = [0u8; 256];
    let ok = if url.starts_with("https://") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let name = match rustls::pki_types::ServerName::try_from(host.clone()) {
            Ok(n) => n,
            Err(_) => return Err("http: no Host in request URL".to_string()),
        };
        let mut t = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connector.connect(name, b),
        )
        .await
        {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => return Err(observatory_tls_err_text(&e)),
            Err(_) => return Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
        };
        write_and_first_block(&mut t, &req, &mut buf).await
    } else {
        write_and_first_block(&mut b, &req, &mut buf).await
    };
    match ok {
        Ok(true) => Ok(()),
        Ok(false) => Err("io: read/write on closed pipe".to_string()),
        Err(e) if e == "closed-write" => Err(proxy_dead_inner_pkg(url, &failure, pkg)),
        // 读阶段才包这一层：CI 上 masque 的 CONNECT-IP 隧道建立失败会走到这里。
        Err(e) if e == "closed-read" => Err(format!(
            "{HTTP_TRANSPORT_BROKEN}{}",
            proxy_dead_inner_pkg(url, &failure, pkg)
        )),
        Err(e) => Err(e),
    }
}

/// socks/http 等 `MiscOutbound` 的 observatory 探活（批次 449）：与代理出站同法，
/// 通过 `handle_misc` 的 duplex 发 HTTP GET。
/// 官方 `readLoop` 在「请求已写出、读响应失败」时加的那层包装。
pub(crate) const HTTP_TRANSPORT_BROKEN: &str = "net/http: HTTP/1.x transport connection broken: ";

/// 往探活连接写 GET 并读首块；`Ok(true)` 表示首块是 HTTP 响应。
///
/// 写和读阶段要分开报：官方 `http.Client`（Go `persistConn.readLoop`）只在**请求已经发出、
/// 读响应时**才把底层错误包成 `net/http: HTTP/1.x transport connection broken: …`；
/// 写请求就失败时是裸的 `io: read/write on closed pipe`（两条链路各有 e2e 覆盖）。
pub(crate) async fn write_and_first_block<
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
>(
    io: &mut T,
    req: &str,
    buf: &mut [u8],
) -> Result<bool, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if tokio::time::timeout(
        std::time::Duration::from_secs(5),
        io.write_all(req.as_bytes()),
    )
    .await
    .map_err(|_| format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}"))?
    .is_err()
    {
        return Err("closed-write".to_string());
    }
    match tokio::time::timeout(std::time::Duration::from_secs(5), io.read(buf)).await {
        Err(_) => Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
        Ok(Err(_)) | Ok(Ok(0)) => Err("closed-read".to_string()),
        Ok(Ok(_)) => Ok(buf.starts_with(b"HTTP/")),
    }
}

pub(crate) async fn observatory_misc_probe(
    m: MiscOutbound,
    url: &str,
    tag: &str,
) -> Result<(), String> {
    // 官方 http.Client 的 5s 超时是从发起请求算起的；wireguard 的失败判定也要占满这 5s
    // （批次 457：复刻 UDP 层真实等待，而不是立刻返回超时文案）。
    let probe_started = std::time::Instant::now();
    // 包名走 `outbound_pkg`（批次 453）：hysteria/masque/wireguard 也是代理出站，
    // 官方 dead 行里是 `proxy/hysteria` 这类真实包路径，不能统一写 `proxy/unknown`。
    let pkg = outbound_pkg(&Target::Misc(m.clone(), tag.to_string())).unwrap_or("proxy/unknown");
    let (_authority, host, path) =
        observatory_url_parts(url).ok_or_else(|| "unsupported protocol scheme".to_string())?;
    let port = _authority
        .rsplit_once(':')
        .and_then(|(_, pp)| pp.parse::<u16>().ok())
        .unwrap_or(80);
    let (mut a, mut b) = tokio::io::duplex(16 * 1024);
    let failure: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let f2 = std::sync::Arc::clone(&failure);
    let host_for_tls = host.clone();
    tokio::spawn(async move {
        let req = socks::Request {
            host,
            port,
            cmd: 1,
            socks4: false,
            user: None,
        };
        let r = handle_misc(
            &mut a,
            m,
            req,
            Reply::Silent,
            &[],
            &std::sync::Arc::new(crate::dns::Resolver::new(Vec::new())),
            None,
            "",
            None,
            None,
        )
        .await;
        if let Err(e) = r {
            *f2.lock_ok() = Some(e.to_string());
        }
    });
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {_authority}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    // https 探活经代理出站时也要自己做 TLS（批次 450）。
    let mut buf = [0u8; 256];
    let result = if url.starts_with("https://") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let name = match rustls::pki_types::ServerName::try_from(host_for_tls.clone()) {
            Ok(n) => n,
            Err(_) => return Err("http: no Host in request URL".to_string()),
        };
        let mut b = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connector.connect(name, b),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(observatory_tls_err_text(&e)),
            Err(_) => return Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
        };
        write_and_first_block(&mut b, &req, &mut buf).await
    } else {
        write_and_first_block(&mut b, &req, &mut buf).await
    };
    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err("io: read/write on closed pipe".to_string()),
        // wireguard 的 UDP 对端不可达时官方出站不会立刻报错，探活会一直等到 HTTP 客户端 5s 超时；
        // rxray 的后台线程会立刻退出，这里统一成官方的超时文案（批次 455）。
        Err(_) if pkg == "proxy/wireguard" => {
            // 官方 wireguard 出站在 UDP 对端不可达时不会立刻报错，TCP 拨号一直挂着，
            // 直到 HTTP 客户端 5s 超时；这里把剩余时间补足，让 dead 行的出现时刻与官方一致。
            let elapsed = probe_started.elapsed();
            if elapsed < std::time::Duration::from_secs(5) {
                tokio::time::sleep(std::time::Duration::from_secs(5) - elapsed).await;
            }
            Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}"))
        }
        Err(e) if e == "closed-write" => Err(proxy_dead_inner_pkg(url, &failure, pkg)),
        // 读阶段才包这一层：CI 上 masque 的 CONNECT-IP 隧道建立失败会走到这里。
        Err(e) if e == "closed-read" => Err(format!(
            "{HTTP_TRANSPORT_BROKEN}{}",
            proxy_dead_inner_pkg(url, &failure, pkg)
        )),
        Err(e) => Err(e),
    }
}

pub(crate) fn proxy_dead_inner_pkg(
    _url: &str,
    failure: &std::sync::Arc<std::sync::Mutex<Option<String>>>,
    pkg: &str,
) -> String {
    let inner = failure
        .lock()
        .ok()
        .and_then(|f| f.clone())
        .unwrap_or_else(|| "io: read/write on closed pipe".to_string());
    let wrapped = if inner.starts_with("app/proxyman/outbound:") {
        inner
    } else {
        format!("app/proxyman/outbound: failed to process outbound traffic > {pkg}: {inner}")
    };
    format!(
        "io: read/write on closed pipewith outbound handler report underlying connection failed > \
app/observatory: underlying connection error > {wrapped}"
    )
}

/// 把 `http://host[:port]/path` 拆成 `(authority, host, path)`；非 http 返回 None。
pub(crate) fn observatory_url_parts(url: &str) -> Option<(String, String, String)> {
    let (rest, default_port) = if let Some(r) = url.strip_prefix("http://") {
        (r, 80)
    } else {
        let r = url.strip_prefix("https://")?;
        (r, 443)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };
    let host = authority
        .rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| authority.clone());
    Some((authority, host, path.to_string()))
}

/// https 探活的通用失败后缀（Go 的 error collector 在 TLS/HTTP 层失败时补的文案）。
pub(crate) const HTTPS_FAIL: &str = "with outbound handler report underlying connection failed > app/observatory: failed to produce report";

/// 官方 `http.Client` 的 5s 超时文案（hysteria 等慢出站的 dead 行就是它）。
pub(crate) const GO_CLIENT_TIMEOUT: &str =
    "context deadline exceeded (Client.Timeout exceeded while awaiting headers)";

pub(crate) fn observatory_tls_err_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    let low = s.to_lowercase();
    // Go：服务端用明文 HTTP 回 https 探活 → `http: server gave HTTP response to HTTPS client`。
    let go = if low.contains("corrupt message")
        || low.contains("invalid content")
        || low.contains("unexpected eof")
    {
        "http: server gave HTTP response to HTTPS client".to_string()
    } else if low.contains("certificate")
        || low.contains("unknown issuer")
        || low.contains("invalid peer certificate")
    {
        "x509: certificate signed by unknown authority".to_string()
    } else {
        format!("remote error: tls: {s}")
    };
    format!("{go}{HTTPS_FAIL}")
}

/// TLS 握手成功后发 GET 并读首块（与 http 分支同语义）。
pub(crate) async fn observatory_https_after_tls(
    mut stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    path: &str,
    host: &str,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write request: {e}"))?;
    let mut buf = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buf),
    )
    .await
    .map_err(|_| "i/o timeout".to_string())?
    .map_err(|e| format!("read response: {e}"))?;
    if buf.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("malformed HTTP response".to_string())
    }
}

/// `app/observatory` 的探活请求：GET `probeURL`（http/https），超时与官方一致（5s）。
pub(crate) async fn observatory_http_probe(url: &str) -> Result<(), String> {
    let (authority, host, path) =
        observatory_url_parts(url).ok_or_else(|| "unsupported protocol scheme".to_string())?;
    let mut stream = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(&authority),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            // 官方 freedom 拨号失败时 observatory 会看到整条底层错误链（批次 439）。
            return Err(format!(
                "io: read/write on closed pipewith outbound handler report underlying connection failed > \
app/observatory: underlying connection error > app/proxyman/outbound: failed to process outbound traffic > \
proxy/freedom: failed to open connection to tcp:{authority} > common/retry: [{}] > \
common/retry: all retry attempts failed",
                crate::send_through::go_dial_err_wrapped(&authority, &e)
            ));
        }
        Err(_) => return Err(format!("dial tcp {authority}: i/o timeout")),
    };
    // https 探活（批次 450）：官方走 Go `http.Client` 的 TLS，握手失败的错误会带上
    // `with outbound handler report underlying connection failed > app/observatory: failed to produce report`。
    if url.starts_with("https://") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_cfg));
        let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
            Ok(n) => n,
            Err(_) => return Err("http: no Host in request URL".to_string()),
        };
        let tls_stream = match connector.connect(server_name, stream).await {
            Ok(s) => s,
            Err(e) => return Err(observatory_tls_err_text(&e)),
        };
        return observatory_https_after_tls(tls_stream, &path, &host).await;
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write request: {e}"))?;
    let mut buf = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buf),
    )
    .await
    .map_err(|_| "i/o timeout".to_string())?
    .map_err(|e| format!("read response: {e}"))?;
    if buf.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("malformed HTTP response".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn concurrent_enabled_defaults_false() {
        assert!(!observatory_concurrent_enabled(&json!({})));
        assert!(!observatory_concurrent_enabled(&json!({"other": 1})));
        // 非布尔值（字符串/数字/null）一律按缺省 false。
        assert!(!observatory_concurrent_enabled(
            &json!({"enableConcurrency": "true"})
        ));
        assert!(!observatory_concurrent_enabled(
            &json!({"enableConcurrency": 1})
        ));
        assert!(!observatory_concurrent_enabled(
            &json!({"enableConcurrency": null})
        ));
    }

    #[test]
    fn concurrent_enabled_bool_values() {
        assert!(observatory_concurrent_enabled(
            &json!({"enableConcurrency": true})
        ));
        assert!(!observatory_concurrent_enabled(
            &json!({"enableConcurrency": false})
        ));
    }

    #[test]
    fn url_parts_http_default_port_and_root_path() {
        let (authority, host, path) = observatory_url_parts("http://example.com").unwrap();
        assert_eq!(authority, "example.com:80");
        assert_eq!(host, "example.com");
        assert_eq!(path, "/");

        let (authority, host, path) = observatory_url_parts("https://example.com").unwrap();
        assert_eq!(authority, "example.com:443");
        assert_eq!(host, "example.com");
        assert_eq!(path, "/");
    }

    #[test]
    fn url_parts_explicit_port_and_path_query() {
        let (authority, host, path) =
            observatory_url_parts("http://example.com:8080/x/y?z=1").unwrap();
        assert_eq!(authority, "example.com:8080"); // 显式端口原样保留，不补默认端口
        assert_eq!(host, "example.com");
        assert_eq!(path, "/x/y?z=1"); // query 随 path 保留

        let (authority, host, path) = observatory_url_parts("https://1.2.3.4:8443/").unwrap();
        assert_eq!(authority, "1.2.3.4:8443");
        assert_eq!(host, "1.2.3.4");
        assert_eq!(path, "/");
    }

    #[test]
    fn url_parts_ipv6_authority_keeps_brackets() {
        // rsplit_once 取最后一个冒号，host 保留 IPv6 方括号（不做去括号归一）。
        let (authority, host, path) = observatory_url_parts("https://[::1]:8443/p").unwrap();
        assert_eq!(authority, "[::1]:8443");
        assert_eq!(host, "[::1]");
        assert_eq!(path, "/p");
    }

    #[test]
    fn url_parts_rejects_non_http() {
        assert!(observatory_url_parts("ftp://example.com/x").is_none());
        assert!(observatory_url_parts("example.com").is_none());
        assert!(observatory_url_parts("http:/example.com").is_none()); // 缺双斜杠
        assert!(observatory_url_parts("").is_none());
    }

    #[test]
    fn sort_targets_lexicographic_by_tag() {
        let mut targets = vec![
            ObsTarget::Freedom("p3".to_string()),
            ObsTarget::Freedom("p1".to_string()),
            ObsTarget::Freedom("p2".to_string()),
        ];
        observatory_sort_targets(&mut targets);
        let tags: Vec<&str> = targets.iter().map(|t| t.tag()).collect();
        assert_eq!(tags, vec!["p1", "p2", "p3"]);
    }

    #[test]
    fn sort_targets_empty_and_single() {
        let mut empty: Vec<ObsTarget> = Vec::new();
        observatory_sort_targets(&mut empty);
        assert!(empty.is_empty());

        let mut one = vec![ObsTarget::Freedom("only".to_string())];
        observatory_sort_targets(&mut one);
        assert_eq!(one[0].tag(), "only");
    }

    fn io_err(msg: &str) -> std::io::Error {
        std::io::Error::other(msg)
    }

    #[test]
    fn tls_err_plain_http_response() {
        for msg in [
            "corrupt message",
            "invalid content",
            "unexpected eof",
            "CORRUPT MESSAGE",
        ] {
            let text = observatory_tls_err_text(&io_err(msg));
            assert!(text.contains("http: server gave HTTP response to HTTPS client"));
            assert!(text.ends_with(HTTPS_FAIL));
        }
    }

    #[test]
    fn tls_err_unknown_ca() {
        for msg in [
            "certificate verify failed",
            "unknown issuer",
            "invalid peer certificate",
        ] {
            let text = observatory_tls_err_text(&io_err(msg));
            assert!(text.contains("x509: certificate signed by unknown authority"));
            assert!(text.ends_with(HTTPS_FAIL));
        }
    }

    #[test]
    fn tls_err_generic_remote_error() {
        let text = observatory_tls_err_text(&io_err("connection reset by peer"));
        assert!(text.contains("remote error: tls: connection reset by peer"));
        assert!(text.ends_with(HTTPS_FAIL));
    }

    // ===== proxy_dead_inner_pkg 错误包装（#236）=====

    fn dead_failure(value: Option<String>) -> std::sync::Arc<std::sync::Mutex<Option<String>>> {
        std::sync::Arc::new(std::sync::Mutex::new(value))
    }

    #[test]
    fn proxy_dead_inner_pkg_defaults_when_failure_absent() {
        let failure = dead_failure(None);
        let out = proxy_dead_inner_pkg("", &failure, "http");
        // 固定外层前缀（当前实现把 "pipe" 与 "with" 连写，按现状固化）。
        assert!(out.starts_with(
            "io: read/write on closed pipewith outbound handler report underlying connection failed > app/observatory: underlying connection error > "
        ));
        // failure 缺失时 inner 回退默认文案，再包一层 outbound 失败前缀。
        assert!(out.contains(
            "app/proxyman/outbound: failed to process outbound traffic > http: io: read/write on closed pipe"
        ));
    }

    #[test]
    fn proxy_dead_inner_pkg_passthrough_existing_outbound_prefix() {
        let inner = "app/proxyman/outbound: dial tcp 127.0.0.1:443: connection refused";
        let failure = dead_failure(Some(inner.to_string()));
        let out = proxy_dead_inner_pkg("http://x", &failure, "http");
        // 已有 outbound 前缀时原样透传，不再重复包 `> http:` 层。
        assert!(out.ends_with(inner));
        assert!(!out.contains("failed to process outbound traffic > http:"));
    }

    #[test]
    fn proxy_dead_inner_pkg_wraps_generic_and_empty_inner() {
        // 普通错误：包上 pkg 层。
        let failure = dead_failure(Some("connection reset".to_string()));
        let out = proxy_dead_inner_pkg("", &failure, "tls");
        assert!(out.contains(
            "app/proxyman/outbound: failed to process outbound traffic > tls: connection reset"
        ));

        // 空串同样走包装分支（不以 outbound 前缀开头）。
        let empty = dead_failure(Some(String::new()));
        let out = proxy_dead_inner_pkg("", &empty, "http");
        assert!(out.contains("app/proxyman/outbound: failed to process outbound traffic > http: "));
    }
}
