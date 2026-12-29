//! 配置校验：入站/出站/传输/策略/掩码链的构建期检查。

#![allow(unused_imports)]

use crate::*;

/// 官方核心在 `core.New` 阶段做的结构检查。保持
/// 轻量，但足以让坏配置在任何监听器绑定之前失败。
/// 官方 `infra/conf/vless.go` 在 Build 期校验 `fallbacks`：xver 只接受 0/1/2、
/// path 必须为空或以 `/` 开头、dest 必须能解析成可拨号地址（或 unix socket）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FallbackDestKind {
    Tcp,
    /// 绝对路径（`/path`）或抽象命名空间（`@name` / `@@padding`）。
    Unix,
    /// `serve-ws-none`：同一条连接上直接跑 ws 服务。
    Serve,
}

/// 官方 `infra/conf/vless.go` 的 dest -> type 推断：
///
/// - `serve-ws-none` → `serve`；
/// - `filepath.IsAbs(dest)` 或以 `@` 开头 → `unix`（`@@` 在 linux/android 上
///   会把 `@` 之后的字节拷进 `RawSockaddrUnix.Path` 长度的缓冲区，尾部补零）；
/// - 纯数字 → `localhost:<port>`，再按 `host:port` 判成 `tcp`；
/// - 其余不能解析的返回 `None`（官方随后报 `please fill in a valid value ...`）。
pub(crate) fn fallback_dest_kind(dest: &str) -> Option<FallbackDestKind> {
    if dest.is_empty() {
        return None;
    }
    if dest == "serve-ws-none" {
        return Some(FallbackDestKind::Serve);
    }
    if dest.starts_with('/') || dest.starts_with('@') {
        return Some(FallbackDestKind::Unix);
    }
    if dest.parse::<u16>().is_ok() {
        return Some(FallbackDestKind::Tcp);
    }
    if is_host_port(dest) {
        return Some(FallbackDestKind::Tcp);
    }
    None
}

/// `net.SplitHostPort` 的可用子集：`1.2.3.4:80`、`[::1]:80`、`example.com:80`。
fn is_host_port(dest: &str) -> bool {
    if dest.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    match dest.rsplit_once(':') {
        Some((h, p)) => !h.is_empty() && !h.contains(':') && p.parse::<u16>().is_ok(),
        None => false,
    }
}

pub(crate) fn validate_fallbacks(fallbacks: &[config::Fallback]) -> Result<(), String> {
    for fb in fallbacks {
        // 官方循环体顺序：path -> dest 类型 -> xver。
        if let Some(p) = fb.path.as_deref() {
            if !p.is_empty() && !p.starts_with('/') {
                return Err(
                    "VLESS fallbacks: \"path\" must be empty or start with \"/\"".to_string(),
                );
            }
        }
        // 官方只判 `Type == ""`：显式给了 `type`（`unix`/`tcp`/`serve`…）时即使 `dest`
        // 缺失/无法解析也放行。
        let type_given = fb.kind.as_deref().is_some_and(|t| !t.is_empty());
        if !type_given && fallback_dest_kind(&fb.dest).is_none() {
            return Err(
                "VLESS fallbacks: please fill in a valid value for every \"dest\"".to_string(),
            );
        }
        if fb.xver > 2 {
            return Err(
                "VLESS fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// 官方 `tcpmaskLoader` / `udpmaskLoader` 注册的类型表（`infra/conf/transport_finalmask.go`）。
pub(crate) const TCP_MASK_KINDS: &[&str] = &[
    "filter",
    "header-custom",
    "proxy-protocol",
    "fragment",
    "sudoku",
    "xmc",
];
pub(crate) const UDP_MASK_KINDS: &[&str] = &[
    "filter",
    "header-custom",
    "mkcp-legacy",
    "noise",
    "salamander",
    "sudoku",
    "xdns",
    "xicmp",
    "realm",
    "udphop",
];
pub(crate) const SUPPORTED_MASK_KINDS: &[&str] = &[
    "filter",
    "header-custom",
    "mkcp-legacy",
    "sudoku",
    "udphop",
    "salamander",
    "xdns",
    "xicmp",
    "realm",
    "noise",
];

/// `finalmask` 分级校验：官方 schema 里认识的类型 → 逐条编译；rxray 未实现的类型显式拒绝；
/// 官方也不认识的类型按 loader 文案报 `unknown config id`。
pub(crate) fn validate_finalmask(
    mask_prefix: &str,
    fm: &config::FinalMaskSettings,
) -> Result<(), String> {
    validate_mask_chain(mask_prefix, &fm.tcp, TCP_MASK_KINDS, false)?;
    validate_mask_chain(mask_prefix, &fm.udp, UDP_MASK_KINDS, true)?;
    // 官方按链序逐层 wrap，`sudoku` 与 `salamander` 的先后决定内外层次；rxray 只实现
    // 「sudoku 在内、salamander 在外」，链序相反时显式拒绝而不是静默按固定层次处理。
    let mut seen_salamander = false;
    for entry in &fm.udp {
        if entry.kind == "salamander" {
            seen_salamander = true;
        }
        if entry.kind == "sudoku" && seen_salamander {
            return Err(format!(
                "{mask_prefix} > finalmask: sudoku must be listed before salamander in the udp chain (rxray only supports sudoku inside salamander)"
            ));
        }
    }
    if fm.quic_params.is_some() {
        // 官方 `QuicParamsConfig.Build` 的全部校验（拥塞档 + 窗口/超时/流数边界）。
        crate::quic_cc::validate(fm.quic_params.as_ref())
            .map_err(|e| format!("{mask_prefix} > infra/conf: {e}"))?;
    }
    Ok(())
}

/// 按官方 `NewFinalMask` 的层次包装 TCP 侧 mask 链（出站方向：sudoku 的
/// classic 用于上行、packed 用于下行）。
pub(crate) async fn wrap_tcp_mask_chain(
    mut base: Transport,
    chain: &[config::MaskEntry],
    host: &str,
    port: u16,
    addrs: (Option<std::net::SocketAddr>, Option<std::net::SocketAddr>),
) -> Result<Transport, String> {
    // 官方 `addProxyProtocolMask`：头**直接写 socket**，在其它 mask 之前，
    // 与它在链里的位置无关。
    for entry in chain.iter() {
        if entry.kind == "proxy-protocol" {
            if let (Some(local), Some(peer)) = (addrs.0, addrs.1) {
                use tokio::io::AsyncWriteExt as _;
                let hdr = crate::app::proxyprotocol::header(
                    crate::app::proxyprotocol::version_of(entry.settings.as_ref()),
                    local,
                    peer,
                );
                base.write_all(&hdr).await.map_err(|e| {
                    format!("proxyprotocol finalmask: failed to write PROXY protocol header: {e}")
                })?;
            }
            break;
        }
    }
    for entry in chain.iter().rev() {
        match entry.kind.as_str() {
            "fragment" => {
                let cfg = fragment_stream::FragConfig::from_settings(entry.settings.as_ref())?;
                base = Transport::Frag(Box::new(fragment_stream::FragStream::new(base, Some(cfg))));
            }
            "sudoku" => {
                let mask = crate::sudoku::SudokuMask::from_settings(entry.settings.as_ref())?;
                let cfg = sudoku_stream::SudokuStreamCfg {
                    tables: mask.tables_cached()?,
                    padding: mask.padding(),
                    client: true,
                };
                base = Transport::Sudoku(Box::new(sudoku_stream::SudokuStream::new(base, &cfg)));
            }
            "xmc" => {
                let cfg = xmc_conf::from_settings(entry.settings.as_ref())?;
                // 握手需要在建立连接时完成（官方是懒握手，但首次读写立刻触发，
                // 这里提前做完可以尽早暴露配置/密码错误）。
                let conn = xmc_stream::connect(Box::new(base), &cfg, host, port)
                    .await
                    .map_err(|e| format!("minecraft finalmask: {e}"))?;
                base = Transport::Xmc(conn);
            }
            "header-custom" => {
                let cfg = hdr_custom_conf::from_settings(entry.settings.as_ref())?;
                // 官方在首次 Write 时才跑 clients/servers 序列（握手完才放行业务字节）；
                // 这里在建立连接时提前完成，效果等价且能立即暴露不匹配。
                let mut ctx = hdr_custom::Ctx::new();
                // 官方 `tcpCustomClientConn.Wrap` 用 `newEvalContextWithAddrs(c.LocalAddr(),
                // c.RemoteAddr())`：local 是本地临时端口，remote 是对端。
                let local = addrs.0.or(None);
                let remote = addrs.1.or_else(|| {
                    format!("{host}:{port}")
                        .parse::<std::net::SocketAddr>()
                        .ok()
                });
                let key = hdr_custom::state_key(local, remote);
                // 官方 `stateStore`：同一对地址 5 秒内抓到的变量会喂给下一次握手。
                if let Some(vars) = hdr_custom::state_get(&key) {
                    ctx.vars.extend(vars);
                }
                hdr_custom::load_metadata(&mut ctx, local, remote);
                hdr_custom::client_handshake(&mut base, &cfg, &mut ctx)
                    .await
                    .map_err(|e| format!("header-custom finalmask: {e}"))?;
                hdr_custom::state_set(&key, ctx.vars);
            }
            // filter 等不是流包装（配置期已各自校验），其余项由
            // `validate_mask_chain` 拦住。
            _ => {}
        }
    }
    Ok(base)
}

/// 单条 mask 链（tcp 或 udp）的分级校验。
pub(crate) fn validate_mask_chain(
    mask_prefix: &str,
    chain: &[config::MaskEntry],
    known: &[&str],
    is_udp: bool,
) -> Result<(), String> {
    for entry in chain {
        if !known.contains(&entry.kind.as_str()) {
            return Err(format!(
                "{mask_prefix} > infra/conf: failed to build mask with type {} > infra/conf: unknown config id: {}",
                entry.kind, entry.kind
            ));
        }
        if entry.kind == "filter" {
            // 官方把每个 `filter` 各自包一层 listener，一条链里出现多条是合法的
            // （逐层过筛，逻辑与）；这里逐条校验，运行期由 maskfilter 叠加。
            // 官方客户端侧 filter 也走 Build（只是运行期不生效），这里同样校验。
            maskfilter::MaskFilter::from_settings(entry.settings.as_ref()).map_err(|e| {
                // `Filter` 的 `[]string` 字段解错属 `encoding/json`，官方不套 `infra/conf: `；
                // Build 里的 `invalid "blockedSourceIPs"` 才带。
                let sep = if e.starts_with("json: cannot unmarshal") {
                    ""
                } else {
                    "infra/conf: "
                };
                format!(
                    "{mask_prefix} > infra/conf: failed to build mask with type filter > {sep}{e}"
                )
            })?;
            continue;
        }
        if entry.kind == "salamander" {
            // 官方 `Salamander.Build`：只反序列化 settings；`packetSize.To > 0` 走 gecko，
            // 非 gecko 的 PSK 长度检查在建立 conn 时（`PSK must be at least 4 bytes`）。
            finalmask_udp::SalamanderMask::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type salamander > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "proxy-protocol" {
            // 官方 `infra/conf.ProxyProtocol.Build`：`version` 缺省/0 取 2，只接受 1、2；
            // 反序列化错（字符串/小数/负数/bool）来自 `encoding/json`，不带 `infra/conf: `。
            let pfx = format!(
                "{mask_prefix} > infra/conf: failed to build mask with type proxy-protocol > "
            );
            match entry.settings.as_ref() {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::Object(obj)) => {
                    if let Some(v) = obj.get("version") {
                        match v {
                            serde_json::Value::Null => {}
                            serde_json::Value::Number(n) => {
                                let ok = n.as_u64().map(|x| x == 1 || x == 2).unwrap_or(false);
                                if !ok && !n.as_u64().map(|x| x <= 2).unwrap_or(false) {
                                    // `0` 是合法（默认 2），其余数值按 Go uint32 解码规则报错。
                                    match n.as_u64() {
                                        Some(0) => {}
                                        Some(x) if x <= u32::MAX as u64 => {
                                            return Err(format!(
                                                "{pfx}infra/conf: PROXY protocol version must be 1 or 2"
                                            ))
                                        }
                                        _ => {
                                            return Err(format!(
                                                "{pfx}json: cannot unmarshal number {n} into Go struct field ProxyProtocol.version of type uint32"
                                            ))
                                        }
                                    }
                                }
                            }
                            other => {
                                return Err(format!(
                                    "{pfx}json: cannot unmarshal {} into Go struct field ProxyProtocol.version of type uint32",
                                    go_json_kind(other)
                                ))
                            }
                        }
                    }
                }
                Some(v) => {
                    return Err(format!(
                        "{pfx}json: cannot unmarshal {} into Go value of type conf.ProxyProtocol",
                        go_json_kind(v)
                    ))
                }
            }
            continue;
        }
        if entry.kind == "sudoku" {
            // 官方 `Sudoku.Build`：只做字段合并，`-test` 期不建表也不校验 ascii/表长
            // （tcp 与 udp 共用同一个 Build）。
            crate::sudoku::SudokuMask::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type sudoku > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "xmc" {
            // 官方 `XMC.Build` 会派生 1024-bit RSA、校验 profile 正则/UUID/textures，
            // `-test` 期就会报（不是运行期）。
            if !is_udp {
                // 官方 `XMC.Build` 的错误**不带** `infra/conf: ` 前缀（与 filter/fragment 不同）。
                xmc_conf::from_settings(entry.settings.as_ref()).map_err(|e| {
                    format!("{mask_prefix} > infra/conf: failed to build mask with type xmc > {e}")
                })?;
                continue;
            }
        }
        if entry.kind == "xicmp" {
            // 官方 `Xicmp.Build`：只做 `ips` 的 `netip.ParseAddr` 校验（错误原文
            // `ParseAddr("..."): unable to parse IP`），`dgram` 的语义到运行期才生效。
            crate::xicmp::config::XicmpCfg::from_settings(entry.settings.as_ref()).map_err(
                |e| {
                    format!(
                        "{mask_prefix} > infra/conf: failed to build mask with type xicmp > {e}"
                    )
                },
            )?;
            continue;
        }
        if entry.kind == "realm" {
            // 官方 `infra/conf.Realm.Build`：url 解析 → scheme/host/port/token/id 校验 →
            // stunServers 非空且逐个 SplitHostPort → 可选 tlsConfig.Build。
            // 错误**不带** `infra/conf: ` 二级前缀（与 xicmp 一致）。
            crate::realm::config::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type realm > {e}")
            })?;
            continue;
        }
        if entry.kind == "xdns" {
            // 官方 `XDNS.Build`：逐域名 `NewDomain`（并 LogInfo 打印 `<name> <cap>`）、
            // 逐 resolver 解析地址、最后校验 `extraPoll`。错误前缀按官方来源区分：
            // 域名错误来自 xdns 包（无 `infra/conf:`），地址/extraPoll 错误来自 conf 包。
            crate::xdns::config::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type xdns > {e}")
            })?;
            continue;
        }
        if entry.kind == "mkcp-legacy" {
            // 官方 `MkcpLegacy.Build`：`header` 空时按 `value` 选 original / aes128gcm，
            // `header` 不是六种之一时报 `invalid header <原文>`。
            crate::mkcp_legacy::MkcpLegacy::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type mkcp-legacy > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "header-custom" {
            // 官方 `HeaderCustomTCP.Build` / `HeaderCustomUDP.Build` 在 `-test` 期就会校验
            // 变量名、种类唯一、randRange、packet 编码与 transform 树（UDP 还校验 mode）。
            let res = if is_udp {
                hdr_custom_conf::from_udp_settings(entry.settings.as_ref()).map(|_| ())
            } else {
                hdr_custom_conf::from_settings(entry.settings.as_ref()).map(|_| ())
            };
            res.map_err(|e| {
                // `encoding/json` 的解码错误官方不额外套 `infra/conf: `，只有业务错误
                //（`unknown udp mode` / `invalid variable name` 等）才带这层前缀。
                if e.starts_with("json: ")
                    || e.starts_with("encoding/hex: ")
                    || e.starts_with("illegal base64")
                    || e.starts_with("unexpected end of JSON input")
                {
                    format!("{mask_prefix} > infra/conf: failed to build mask with type header-custom > {e}")
                } else {
                    format!("{mask_prefix} > infra/conf: failed to build mask with type header-custom > infra/conf: {e}")
                }
            })?;
            continue;
        }
        if entry.kind == "fragment" {
            // 官方 `FragmentMask.Build`：packets/length/delay/lengths/delays/maxSplit 的
            // 取值范围校验全部在 Build 期完成（`-test` 就会报）。
            if !is_udp {
                fragment_stream::FragConfig::from_settings(entry.settings.as_ref()).map_err(|e| {
                    // `packets` 的 string 类型错来自 `encoding/json`，官方不套 `infra/conf: `。
                    let sep = if e.starts_with("json: cannot unmarshal") {
                        ""
                    } else {
                        "infra/conf: "
                    };
                    format!("{mask_prefix} > infra/conf: failed to build mask with type fragment > {sep}{e}")
                })?;
                continue;
            }
        }
        if entry.kind == "noise" {
            // 官方 `udpmaskLoader` 只在 udp 链注册 noise；`NoiseMask.Build` 期就校验
            // reset/rand/randRange/packet 编码/exp 表达式。`script` 分支要 Lua 运行时，
            // 这里显式拒绝。
            if is_udp {
                crate::noise_mask::NoiseCfg::from_settings(entry.settings.as_ref()).map_err(|e| {
                    // 官方 `PraseByteSlice` 的 hex/base64 报错是裸错误（没有 `infra/conf:` 前缀）。
                    let inner = if e.starts_with("encoding/")
                        || e.starts_with("illegal base64")
                        || e.starts_with("json: ")
                    {
                        e
                    } else {
                        format!("infra/conf: {e}")
                    };
                    format!("{mask_prefix} > infra/conf: failed to build mask with type noise > {inner}")
                })?;
                continue;
            }
        }
        if entry.kind == "udphop" {
            // 官方 Build 期只把 settings 反序列化成 `udphop.Config`；
            // `intervalMin/Max >= 5` 是运行期 `NewUDPHopConn` 的检查。
            quinn_migrate::UdpHopSettings::from_conf(entry.settings.as_ref()).map_err(|e| {
                // `remoteIPs` 的 `[]string` 解错来自 `encoding/json`，官方不套 `infra/conf: `。
                let sep = if e.starts_with("json: cannot unmarshal") {
                    ""
                } else {
                    "infra/conf: "
                };
                format!(
                    "{mask_prefix} > infra/conf: failed to build mask with type udphop > {sep}{e}"
                )
            })?;
            continue;
        }
        return Err(format!(
            "{mask_prefix} > infra/conf: failed to build mask with type {} > \
finalmask {} is not implemented (rxray supports: {})",
            entry.kind,
            entry.kind,
            SUPPORTED_MASK_KINDS.join(",")
        ));
    }
    Ok(())
}

/// streamSettings 里「已解析但没实现」的项必须显式拒绝：静默忽略等于
/// 配置声称加了伪装/分流，实际以裸协议上线。
/// `RealitySettings` 没有实现 `Serialize`（只用于反序列化），这里按官方 JSON 字段名
/// 重新拼一份，供 `confpb::build_reality_config` 做同一套校验。
/// 官方 `REALITYConfig.Build` 的 target 推导：先按 uint16 解（`null` 解成功得 0），
/// 再按字符串解，失败则空串（批次 328）。
pub(crate) fn reality_dest_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "0".to_string(),
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(u) if u <= u16::MAX as u64 => u.to_string(),
            _ => String::new(),
        },
        serde_json::Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

pub(crate) fn reality_settings_json(rs: &config::RealitySettings) -> serde_json::Value {
    fn put(m: &mut serde_json::Map<String, serde_json::Value>, k: &str, v: &Option<String>) {
        if let Some(v) = v.as_ref() {
            m.insert(k.to_string(), serde_json::Value::String(v.clone()));
        }
    }
    let mut m = serde_json::Map::new();
    put(&mut m, "serverName", &rs.server_name);
    put(&mut m, "publicKey", &rs.public_key);
    put(&mut m, "shortId", &rs.short_id);
    put(&mut m, "password", &rs.password);
    put(&mut m, "spiderX", &rs.spider_x);
    put(&mut m, "mldsa65Verify", &rs.mldsa65_verify);
    put(&mut m, "fingerprint", &rs.fingerprint);
    if let Some(v) = rs.target.as_ref().or(rs.dest.as_ref()) {
        m.insert("dest".into(), v.clone());
    }
    put(&mut m, "privateKey", &rs.private_key);
    if !rs.server_names.is_empty() {
        m.insert("serverNames".into(), serde_json::json!(rs.server_names));
    }
    if !rs.short_ids.is_empty() {
        m.insert("shortIds".into(), serde_json::json!(rs.short_ids));
    }
    if rs.max_time_diff != 0 {
        m.insert("maxTimeDiff".into(), serde_json::json!(rs.max_time_diff));
    }
    if let Some(v) = rs.xver.as_ref() {
        m.insert("xver".into(), v.clone());
    }
    put(&mut m, "minClientVer", &rs.min_client_ver);
    put(&mut m, "maxClientVer", &rs.max_client_ver);
    put(&mut m, "mldsa65Seed", &rs.mldsa65_seed);
    if let Some(v) = rs.limit_fallback_upload.as_ref() {
        m.insert("limitFallbackUpload".into(), v.clone());
    }
    if let Some(v) = rs.limit_fallback_download.as_ref() {
        m.insert("limitFallbackDownload".into(), v.clone());
    }
    serde_json::Value::Object(m)
}

pub(crate) fn check_stream(
    _who: &str,
    mask_prefix: &str,
    ss: &config::StreamSettings,
) -> Result<(), String> {
    // 官方 `StreamConfig.Build` 的层次是「传输 → security → TLS → hysteria/masque →
    // sockopt → finalmask」，mask 链与 `quicParams` 的校验排在这些之后，所以挪到函数末尾。
    // 官方 `TransportProtocol.Build` 的别名归一：`http`/`quic` 两个旧传输已移除，
    // 而且这条校验在 `security` 分派**之前**（用「坏 network + 坏 security」探出的顺序）。
    let net = ss
        .network
        .clone()
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    match net.as_str() {
        "http" | "h2" => {
            return Err(format!(
                "{mask_prefix} > common/errors: The feature HTTP transport (without header padding, etc.) has been removed and migrated to XHTTP stream-one H2 & H3. Please update your config(s) according to release note and documentation."
            ))
        }
        "quic" => {
            return Err(format!(
                "{mask_prefix} > common/errors: The feature QUIC transport (without web service, etc.) has been removed and migrated to XHTTP stream-one H3. Please update your config(s) according to release note and documentation."
            ))
        }
        _ => {}
    }
    // 官方 `StreamConfig.Build` 的 `security` 分派：空 / `none` / `tls` 之外只有 `reality`，
    // `xtls` 是已移除特性，其余一律 `Unknown security`。
    let security = ss.security.clone().unwrap_or_default();
    match security.to_ascii_lowercase().as_str() {
        "" | "none" | "tls" => {}
        "reality" => {
            let net = ss
                .network
                .clone()
                .unwrap_or_else(|| "tcp".into())
                .to_ascii_lowercase();
            // 官方 `TransportProtocol.Build` 先做别名归一（`raw`=`tcp`、`xhttp`=`splithttp`）。
            let transport = match net.as_str() {
                "raw" | "tcp" => "tcp",
                "xhttp" | "splithttp" => "splithttp",
                "kcp" | "mkcp" => "mkcp",
                "ws" | "websocket" => "websocket",
                other => other,
            };
            if !matches!(transport, "tcp" | "splithttp" | "grpc") {
                return Err(format!(
                    "{mask_prefix} > infra/conf: REALITY only supports RAW, XHTTP and gRPC for now."
                ));
            }
            let Some(rs) = ss.reality_settings.as_ref() else {
                return Err(format!(
                    "{mask_prefix} > infra/conf: REALITY: Empty \"realitySettings\"."
                ));
            };
            // 字段级校验与 `confpb` 的 pb 转换共用同一套文案（`REALITYConfig.Build`）。
            let raw = reality_settings_json(rs);
            crate::confpb::build_reality_config(&raw).map_err(|e| {
                format!(
                    "{mask_prefix} > infra/conf: Failed to build REALITY config. > infra/conf: {e}"
                )
            })?;
        }
        "xtls" => {
            return Err(format!(
                "{mask_prefix} > common/errors: The feature Legacy XTLS has been removed and migrated to xtls-rprx-vision with TLS or REALITY. Please update your config(s) according to release note and documentation."
            ))
        }
        other => {
            return Err(format!(
                "{mask_prefix} > infra/conf: Unknown security \"{other}\"."
            ))
        }
    }
    // 官方 TLSConfig.Build：allowInsecure 已删除、pcs/vcn 在这里解析。
    // 只有 `security: "tls"` 才会构建 TLS 配置；`none` / 缺省 / `reality` 都整段
    // 忽略 `tlsSettings`（reality 走自己的 REALITY 分支，不读证书）。
    if security.eq_ignore_ascii_case("tls") {
        if let Some(ts) = ss.tls_settings.as_ref() {
            if let Err(e) = check_out_tls_build(ts) {
                return Err(format!(
                    "{mask_prefix} > infra/conf: Failed to build TLS config. > {e}"
                ));
            }
            crate::peer_verify::TlsClientPolicy::from_settings(ts, None).map_err(|e| {
                format!("{mask_prefix} > infra/conf: Failed to build TLS config. > {e}")
            })?;
        }
    }
    if let Some(hy) = ss.hysteria_settings.as_ref() {
        hy.validate().map_err(|e| {
            format!(
                "{mask_prefix} > infra/conf: Failed to build Hysteria config. > infra/conf: {e}"
            )
        })?;
    }
    if let Some(fm) = ss.finalmask.as_ref() {
        validate_finalmask(mask_prefix, fm)?;
    }
    Ok(())
}

/// `filter` 是入站监听层过滤器：本批只接线了 vless/vmess/trojan 的 TCP 系传输
/// （`run_server` / `run_trojan_server` 的 accept 钩子）。其余协议或 UDP 系传输
/// 配了 filter 也不会有任何效果，必须显式拒绝而不是静默忽略。
pub(crate) fn check_inbound_filter(
    protocol: &str,
    tag: &str,
    ss: &config::StreamSettings,
    mask_prefix: &str,
) -> Result<(), String> {
    let has_filter = ss
        .finalmask
        .as_ref()
        .map(|fm| {
            fm.tcp
                .iter()
                .chain(fm.udp.iter())
                .any(|e| e.kind == "filter")
        })
        .unwrap_or(false);
    if !has_filter {
        return Ok(());
    }
    let net = ss.network.clone().unwrap_or_else(|| "tcp".into());
    // `splithttp` 与 `xhttp` 同义（批次 268）。
    let net = if net == "splithttp" {
        "xhttp".to_string()
    } else {
        net
    };
    let tcp_family = matches!(
        net.as_str(),
        "tcp" | "raw" | "ws" | "httpupgrade" | "grpc" | "h2" | "http" | "xhttp" | "masque"
    );
    let h3 = net == "xhttp"
        && ss
            .tls_settings
            .as_ref()
            .map(|t| t.alpn.iter().any(|a| a == "h3"))
            .unwrap_or(false);
    // hysteria 是 UDP 传输，官方 `filter` 包的是 `ListenPacket`：rxray 按来源地址丢连接。
    if protocol == "hysteria" || net == "hysteria" {
        return Ok(());
    }
    // `tun` 是 L3 监听，没有 TCP accept 层。官方只是把 `filter` 编译进
    // streamSettings，从不使用，所以配置照旧通过；这里同样放行。
    if protocol == "tun" || net == "tun" {
        return Ok(());
    }
    let protocol_ok = matches!(
        protocol,
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "socks"
            | "http"
            | "mixed"
            | "dokodemo-door"
            | "tunnel"
            | "masque"
    );
    if !protocol_ok || !tcp_family || h3 {
        return Err(format!(
            "{mask_prefix} > finalmask filter is not implemented for inbound {tag} (rxray supports socks/http/mixed/dokodemo-door/vless/vmess/trojan/shadowsocks/tunnel/masque inbounds over tcp)"
        ));
    }
    Ok(())
}

/// 官方 `app/log.ParseMaskAddress`：`log.maskAddress` 的值域校验，错误发生在
/// `core.CreateServer`（`-test` 同样会走到），错误链只带 `main: failed to create server >`。
///
/// 取值：`half`/`quarter`/`full`/空串按预设；其余按 `+` 分成 v4/v6 两段，各段去掉前导 `/`
/// 后走 `strconv.Atoi`。只有 v4 段做 `%8 == 0 && 0..=32` 校验。
pub(crate) fn log_mask_create_error(cfg: &Config) -> Option<String> {
    let raw = cfg.log.as_ref()?.mask_address.as_deref()?;
    match parse_mask_address(raw) {
        Ok(()) => None,
        Err(inner) => Some(format!("main: failed to create server > {inner}")),
    }
}

fn parse_mask_address(raw: &str) -> Result<(), String> {
    let mut m4: i64 = 0;
    match raw {
        "half" => m4 = 16,
        "quarter" => m4 = 8,
        "full" => m4 = 0,
        "" => {}
        other => {
            let parts: Vec<&str> = other.split('+').collect();
            if let Some(p) = parts.first().filter(|p| !p.is_empty()) {
                m4 = go_atoi(p.strip_prefix('/').unwrap_or(p))?;
            }
            if let Some(p) = parts.get(1).filter(|p| !p.is_empty()) {
                go_atoi(p.strip_prefix('/').unwrap_or(p))?;
            }
        }
    }
    if m4 % 8 != 0 || !(0..=32).contains(&m4) {
        return Err(
            "app/log: Log Mask: ipv4 mask must be divisible by 8 and between 0-32".to_string(),
        );
    }
    Ok(())
}

/// Go `strconv.Atoi` 的错误文案（`parsing "x": invalid syntax` / `value out of range`）。
/// Go 的 `int` 在 linux/amd64 上是 64 位，所以这里按 `i64` 解析。
fn go_atoi(s: &str) -> Result<i64, String> {
    match s.parse::<i64>() {
        Ok(v) => Ok(v),
        Err(e) => {
            let why = match e.kind() {
                std::num::IntErrorKind::PosOverflow | std::num::IntErrorKind::NegOverflow => {
                    "value out of range"
                }
                _ => "invalid syntax",
            };
            Err(format!(
                "strconv.Atoi: parsing \"{}\": {why}",
                crate::app::dnsconf::go_quote(s)
            ))
        }
    }
}

/// 官方 `proxy/masque.NewServer` 里的地址池校验：`-test` 也会走到「创建服务」这一步。
pub(crate) fn check_masque_servers(cfg: &Config) -> Result<(), String> {
    for inb in cfg.inbounds.iter().filter(|i| i.protocol_is("masque")) {
        let settings = masque::MasqueServerSettings::from_in(
            inb.settings.as_ref().unwrap_or(&Default::default()),
            inb.stream_settings.as_ref(),
        )
        .map_err(|e| format!("masque inbound: {e}"))?;
        settings
            .validate_host_addrs()
            .map_err(|e| format!("main: failed to create server > proxy/masque: {e}"))?;
    }
    Ok(())
}

/// 官方 `common/uuid.ParseString` 的校验版：直接复用 convert 侧的规范化实现
/// （短名 UUIDv5 派生、32..=36 逐字节 hex、其余 `invalid UUID`），错误文案自带
/// `common/uuid:` / `encoding/hex:` 包名，调用方拼链时不再叠 `infra/conf: `。
pub(crate) fn check_uuid_official(raw: &str) -> Result<(), String> {
    crate::confpb::normalize_uuid(raw).map(|_| ())
}

/// 官方 `infra/conf/xray.go` 的监听地址分类：`listen` 是绝对路径（或以 `@` 开头的
/// 抽象 socket 名）时走 Unix Domain Socket 分支，此时官方把 `PortList` 置空，
/// proxyman 没有端口可监听 —— **既不建 listener、也不打 `creating stream worker`、
/// 不报错**（实测 `listen: "/nonexist/dir/x.sock"` 只打 started）。这里同样跳过。
pub(crate) fn listen_is_unix_socket(inbound: &crate::config::Inbound) -> bool {
    listen_is_unix_socket_addr(inbound.listen.as_deref())
}

/// 上面的纯字符串判定（便于单测）。官方判据是 `filepath.IsAbs(domain) || domain[0] == '@'`。
pub(crate) fn listen_is_unix_socket_addr(listen: Option<&str>) -> bool {
    match listen {
        Some(l) => l.starts_with('/') || l.starts_with('@'),
        None => false,
    }
}

/// 官方 `Address.Build()` 前的 domain strategy 白名单（`OutboundDetourConfig` 与 freedom 共用）。
/// `sockopt.domainStrategy` 的入站侧校验（官方 `transport_sockopt.go`，先于
/// `addressPortStrategy`；错误链比出站少一层 `failed to build stream settings`）。
fn check_sockopt_domain_in(tag: &str, ss: &config::StreamSettings) -> Result<(), String> {
    let Some(v) = ss
        .sockopt
        .as_ref()
        .and_then(|s| s.domain_strategy.as_deref())
    else {
        return Ok(());
    };
    if is_domain_strategy(v) {
        return Ok(());
    }
    Err(format!(
        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: Failed to build sockopt. > \
infra/conf: unsupported domain strategy: {v}"
    ))
}

/// `sockopt.domainStrategy` 的出站侧校验（错误链多一层 `failed to build stream settings`）。
fn check_sockopt_domain_out(tag: &str, ss: &config::StreamSettings) -> Result<(), String> {
    let Some(v) = ss
        .sockopt
        .as_ref()
        .and_then(|s| s.domain_strategy.as_deref())
    else {
        return Ok(());
    };
    if is_domain_strategy(v) {
        return Ok(());
    }
    Err(format!(
        "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build sockopt. > \
infra/conf: unsupported domain strategy: {v}"
    ))
}

pub(crate) fn is_domain_strategy(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "" | "asis"
            | "useip"
            | "useipv4"
            | "useipv6"
            | "useipv4v6"
            | "useipv6v4"
            | "forceip"
            | "forceipv4"
            | "forceipv6"
            | "forceipv4v6"
            | "forceipv6v4"
    )
}

/// 官方 `net.ParseAddress` 的「是不是 IP 字面量」判定；域名走 `unable to send through`。
pub(crate) fn is_ip_literal(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// 复刻 Go `encoding/base64` 的 `CorruptInputError`：返回 `illegal base64 data at input byte`
/// 里的下标（即 `CorruptInputError` 值），`None` 表示解码成功。逐条照抄 Go
/// `(*Encoding).Decode` / `decodeQuantum` 的判定顺序，`padded` 对应 `StdEncoding`
/// 与 `RawStdEncoding` 的差别（后者 `padChar == NoPadding`）。
pub(crate) fn go_b64_corrupt_index(src: &[u8], url: bool, padded: bool) -> Option<usize> {
    fn val(b: u8, url: bool) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' if !url => Some(62),
            b'/' if !url => Some(63),
            b'-' if url => Some(62),
            b'_' if url => Some(63),
            _ => None,
        }
    }
    fn quantum(src: &[u8], si0: usize, url: bool, padded: bool) -> (usize, Option<usize>) {
        let mut si = si0;
        let mut j: i32 = 0;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return (si, None);
                }
                if j == 1 || padded {
                    return (si, Some(si - j as usize));
                }
                break;
            }
            let inb = src[si];
            si += 1;
            if val(inb, url).is_some() {
                j += 1;
                continue;
            }
            if inb == b'\n' || inb == b'\r' {
                continue;
            }
            if inb != b'=' || !padded {
                return (si, Some(si - 1));
            }
            match j {
                0 | 1 => return (si, Some(si - 1)),
                2 => {
                    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                        si += 1;
                    }
                    if si == src.len() {
                        return (si, Some(src.len()));
                    }
                    if src[si] != b'=' {
                        return (si, Some(si - 1));
                    }
                    si += 1;
                }
                _ => {}
            }
            while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                si += 1;
            }
            if si < src.len() {
                return (si, Some(si));
            }
            break;
        }
        (si, None)
    }
    let mut si = 0;
    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
        si += 1;
    }
    if si == src.len() {
        return None;
    }
    loop {
        let (nsi, err) = quantum(src, si, url, padded);
        if err.is_some() {
            return err;
        }
        if nsi <= si {
            return None;
        }
        si = nsi;
        if si >= src.len() {
            return None;
        }
    }
}

/// 官方 `infra/conf.ParseWireGuardKey` 规范化后的字节数：64 位 hex 原样是 32 字节，
/// 否则按 base64（去一个尾部 `=`，含 `+`/`/` 用 RawStd，否则 RawURL）解出实际长度。
/// 建 server 期 `wireguard.ParseKey` 只认 hex，长度不为 32 就报 `len(slice) != 32`。
fn wg_key_bytes(key: &str) -> Option<usize> {
    if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(32);
    }
    use base64::Engine as _;
    let trimmed = key.strip_suffix('=').unwrap_or(key);
    let decoded = if trimmed.contains('+') || trimmed.contains('/') {
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed)
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed)
    };
    decoded.ok().map(|v| v.len())
}

/// 官方 `infra/conf/ParseWireGuardKey`：空串先报 `key must not be empty`；正好 64 字符且
/// 是合法 hex 时直接返回（不解 base64）；否则去掉**一个**尾部 `=`，含 `+`/`/` 用
/// `RawStdEncoding`，否则 `RawURLEncoding`，失败包一层 `failed to deserialize key`。
pub(crate) fn parse_wireguard_key_error(key: &str) -> Option<String> {
    if key.is_empty() {
        return Some("key must not be empty".to_string());
    }
    if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let trimmed = key.strip_suffix('=').unwrap_or(key);
    let url = !(trimmed.contains('+') || trimmed.contains('/'));
    go_b64_corrupt_index(trimmed.as_bytes(), url, false)
        .map(|i| format!("failed to deserialize key > illegal base64 data at input byte {i}"))
}

/// 复刻 Go `encoding/base64` 的错误文案；官方 wireguard 的密钥与 blackhole 的
/// `customResponseData` 都用 Go 的 bytes 解码，非法字符位置就是 Go 的 `input byte`。
pub(crate) fn go_base64_check(data: &str) -> Result<(), String> {
    match go_b64_corrupt_index(data.as_bytes(), false, true) {
        None => Ok(()),
        Some(i) => Err(format!("illegal base64 data at input byte {i}")),
    }
}

/// 官方 `OutboundDetourConfig.Build` 的前三段：proxySettings → targetStrategy → sendThrough。
/// 这三段发生在协议 handler 之前，错误链只有 `failed to build outbound config with tag <tag>`。
pub(crate) fn validate_out_detour(o: &config::Outbound) -> Result<(), String> {
    let tag = o.tag.clone().unwrap_or_default();
    let head = format!("infra/conf: failed to build outbound config with tag {tag} > ");
    if o.proxy_settings.is_some() {
        return Err(format!(
            "{head}common/errors: The feature outbound \"proxySettings\" has been removed and migrated to \"streamSettings.sockopt.dialerProxy\". Please update your config(s) according to release note and documentation."
        ));
    }
    if let Some(v) = o.target_strategy.as_deref() {
        if !is_domain_strategy(v) {
            return Err(format!(
                "{head}infra/conf: unsupported target domain strategy: {v}"
            ));
        }
    }
    if let Some(v) = o.send_through.as_deref() {
        // 带 `/` 的一律按 CIDR 放过（官方只切出 ViaCidr，不再校验）；其余按 `net.ParseAddress`
        // 的结果判定：IP 字面量放行，域名只认 `origin`/`srcip`。
        if !v.contains('/') && !is_ip_literal(v) && v != "origin" && v != "srcip" {
            return Err(format!("{head}infra/conf: unable to send through: {v}"));
        }
    }
    Ok(())
}

/// 官方 ss/trojan 出站的扁平写法兼容：`address` 非 nil 时覆盖 `servers`（`Build` 里
/// 就是先做这一步再数长度）。
pub(crate) fn out_servers(st: &config::OutSettings) -> Vec<config::TrojanServer> {
    // `settings.servers` 在 26.12.22 已删除（构建时直接报迁移错），旧形态进来的路径只
    // 用于报错前的告警顺序；扁平写法永远只有一个端点，address 缺省也给零值继续。
    if let Some(servers) = st.servers.as_ref() {
        return servers.clone();
    }
    vec![config::TrojanServer {
        address: st.address.as_ref().map(|a| a.text_or_empty()),
        port: st.port,
        password: st.password.clone().or_else(|| st.pass.clone()),
        method: st.method.clone(),
        // socks/http 扁平的 `user` 非空时官方会在 servers[0] 里塞一个 users 元素
        // （只影响「users 至多一个」这条校验）。
        users: if st.user.is_some() {
            vec![config::User {
                pass: st.pass.clone(),
                ..Default::default()
            }]
        } else {
            Vec::new()
        },
        flow: st.flow.clone(),
    }]
}

/// 官方 vless/vmess 出站的扁平写法兼容：`address` 非 nil 时覆盖 `vnext`。
pub(crate) fn out_vnexts(st: &config::OutSettings) -> Vec<config::VNext> {
    // 26.12.22 的出站只剩扁平写法（`settings.vnext` 已移除）：官方 `ServerEndpoint`
    // 恒为一个，`address` 缺省就是零值，所以这里永远返回单条，只有旧 `vnext` 才可能
    // 是多条。`[0]` 取值因此不再可能越界（此前缺 address 时返回空表会 panic）。
    if let Some(v) = st.vnext.as_ref() {
        return v.clone();
    }
    vec![config::VNext {
        address: st.address.as_ref().map(|a| a.text_or_empty()),
        port: st.port.unwrap_or(0),
        users: vec![config::User {
            id: st.id.clone().unwrap_or_default(),
            flow: st.flow.clone().unwrap_or_default(),
            encryption: st.encryption.clone(),
            ..Default::default()
        }],
    }]
}

/// 官方 `infra/conf.ParseRangeString`：`"114"`、`"114-514"`、`"-1919--810"`、`""`（视为 0）。
pub(crate) fn freedom_range_string(s: &str) -> Result<(i64, i64), String> {
    if let Ok(v) = s.parse::<i64>() {
        return Ok((v, v));
    }
    if s.is_empty() {
        return Ok((0, 0));
    }
    let pair: Vec<&str> = if let Some(rest) = s.strip_prefix('-') {
        match rest.find('-') {
            Some(i) => vec![&s[..i + 1], &rest[i + 1..]],
            None => vec![s],
        }
    } else {
        s.splitn(2, '-').collect()
    };
    if pair.len() == 2 {
        if let (Ok(l), Ok(r)) = (pair[0].parse::<i64>(), pair[1].parse::<i64>()) {
            return Ok((l, r));
        }
    }
    Err(format!("infra/conf: invalid range string: {s}"))
}

/// 官方 `Int32Range.UnmarshalJSON`：字符串走 `ParseRangeString`、整数原样、对象取 `from/to`；
/// 其余（含非法字符串）报 `Invalid integer range`，且错误发生在 **JSON 解析层**
/// （错误链是 `failed to load outbound detour config for protocol <p>`）。
pub(crate) fn freedom_range_value(r: &config::IntRange) -> Result<(i64, i64), &'static str> {
    const BAD: &str =
        "Invalid integer range, expected either string of form \"1-2\" or plain integer.";
    match r {
        config::IntRange::Str(s) => freedom_range_string(s).map_err(|_| BAD),
        config::IntRange::Int(v) => Ok((*v, *v)),
        config::IntRange::Pair { from, to } => Ok((*from, *to)),
        config::IntRange::Any(_) => Err(BAD),
    }
}

/// 复刻 Go `net.SplitHostPort` 的三种错误（官方 freedom `redirect` 用它切地址）。
pub(crate) fn go_split_host_port(s: &str) -> Result<(String, String), String> {
    if !s.contains(':') {
        return Err(format!("address {s}: missing port in address"));
    }
    if s.starts_with('[') {
        let Some(end) = s.rfind(']') else {
            return Err(format!("address {s}: missing ']' in address"));
        };
        if !s[end + 1..].starts_with(':') {
            return Err(format!("address {s}: missing port in address"));
        }
        return Ok((s[1..end].to_string(), s[end + 2..].to_string()));
    }
    if s.matches(':').count() > 1 {
        return Err(format!("address {s}: too many colons in address"));
    }
    let i = s.rfind(':').unwrap();
    Ok((s[..i].to_string(), s[i + 1..].to_string()))
}

/// 官方 `common/net.PortFromString`：非数字/超 65535 都报 `invalid port range: <原文或数值>`。
pub(crate) fn go_port_from_string(s: &str) -> Result<u16, String> {
    let Ok(v) = s.parse::<u64>() else {
        return Err(format!("common/net: invalid port range: {s}"));
    };
    if v > 65535 || v >= (1 << 32) {
        return Err(format!("common/net: invalid port range: {v}"));
    }
    Ok(v as u16)
}

/// Go `encoding/hex.DecodeString` 的错误文案。
pub(crate) fn go_hex_check(data: &str) -> Result<(), String> {
    if !data.len().is_multiple_of(2) {
        return Err("encoding/hex: odd length hex string".to_string());
    }
    for ch in data.chars() {
        if !ch.is_ascii_hexdigit() {
            return Err(format!(
                "encoding/hex: invalid byte: U+{:04X} '{}'",
                ch as u32, ch
            ));
        }
    }
    Ok(())
}

/// Go `base64.RawURLEncoding`（官方 `ParseNoise` 先把 `+`/`/`/`=` 归一化成 URL 安全字母表，
/// 所以错误位置以归一化后的串为准）。
pub(crate) fn go_base64_url_check(data: &str) -> Result<(), String> {
    let normalized = data.replace('+', "-").replace('/', "_").replace('=', "");
    match go_b64_corrupt_index(normalized.as_bytes(), true, false) {
        None => Ok(()),
        Some(i) => Err(format!("illegal base64 data at input byte {i}")),
    }
}

/// 官方 `ParseNoise` 的产物：`packet` 为 `None` 时用随机长度。
pub(crate) fn noise_cfgs_from(st: &config::OutSettings) -> Vec<freedom_noise::NoiseCfg> {
    let Some(list) = st.noises.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for n in list {
        let kind = n.kind.clone().unwrap_or_default();
        let raw = n.packet.clone().unwrap_or_default();
        let packet = match kind.as_str() {
            "rand" => None,
            "str" => Some(raw.clone().into_bytes()),
            "hex" => hex_decode(&raw).ok(),
            "base64" => b64_url_decode(&raw).ok(),
            _ => None,
        };
        if kind != "rand" && packet.is_none() {
            continue;
        }
        let (len_min, len_max) = if kind == "rand" {
            freedom_range_string(raw.trim()).unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        let (delay_min, delay_max) = n
            .delay
            .as_ref()
            .and_then(|d| freedom_range_value(d).ok())
            .unwrap_or((0, 0));
        out.push(freedom_noise::NoiseCfg {
            apply_to: freedom_noise::ApplyTo::parse(&n.apply_to.clone().unwrap_or_default()),
            packet,
            len_min: len_min.max(0) as u64,
            len_max: len_max.max(0) as u64,
            delay_min: delay_min.max(0) as u64,
            delay_max: delay_max.max(0) as u64,
        });
    }
    out
}

pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if !s.len().is_multiple_of(2) {
        return Err(());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or(())?;
        let lo = (pair[1] as char).to_digit(16).ok_or(())?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

pub(crate) fn b64_url_decode(s: &str) -> Result<Vec<u8>, ()> {
    use base64::Engine as _;
    let normalized = s.replace('+', "-").replace('/', "_").replace('=', "");
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(normalized.as_bytes())
        .map_err(|_| ())
}

/// 把配置期已校验过的 `fragment` 转成运行期参数（官方 `freedom.Fragment` 的 uint64 形态）。
pub(crate) fn fragment_cfg_from(
    f: &config::FreedomFragment,
) -> Option<freedom_fragment::FragmentCfg> {
    let packets = f.packets.clone().unwrap_or_default().to_ascii_lowercase();
    let (from, to) = match packets.as_str() {
        "tlshello" => (0u64, 1u64),
        "" => (0, 0),
        other => {
            let (a, b) = freedom_range_string(other).ok()?;
            (a as u64, b as u64)
        }
    };
    let (length_min, length_max) = freedom_range_value(f.length.as_ref()?).ok()?;
    let (interval_min, interval_max) = freedom_range_value(f.interval.as_ref()?).ok()?;
    let (max_split_min, max_split_max) = f
        .max_split
        .as_ref()
        .and_then(|r| freedom_range_value(r).ok())
        .unwrap_or((0, 0));
    Some(freedom_fragment::FragmentCfg {
        packets_from: from,
        packets_to: to,
        length_min: length_min as u64,
        length_max: length_max as u64,
        interval_min: interval_min.max(0) as u64,
        interval_max: interval_max.max(0) as u64,
        max_split_min: max_split_min.max(0) as u64,
        max_split_max: max_split_max.max(0) as u64,
    })
}

/// 官方各出站协议的 `Build()` 字段校验（顺序逐字对齐 `infra/conf/*.go`）。
/// 官方 `requiresTransportSecurity`：`sendThrough` 无关，只看出站服务器地址。
/// IP 用 Go 标准库语义（`IsPrivate` = RFC1918 + `fc00::/7`、`IsLoopback`、`IsLinkLocalUnicast`），
/// 域名用 `geodata.GetPrivateDomainMatcher`（`lan` / `local` / `localhost` / `home.arpa` … 加无点域名）。
pub(crate) fn requires_transport_security(address: Option<&str>) -> bool {
    let Some(raw) = address else { return true };
    if raw.is_empty() {
        return true;
    }
    match raw.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            !(v4.is_private() || v4.is_loopback() || v4.is_link_local())
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            !(v6.is_unique_local() || v6.is_loopback() || v6.is_unicast_link_local())
        }
        Err(_) => !is_private_domain(raw),
    }
}

/// 官方 `Geodata` 的私有域名表：按 `Domain` 规则（命中自身或子域）再加一条无点域名正则。
pub(crate) fn is_private_domain(raw: &str) -> bool {
    let domain = raw.trim_end_matches('.').to_ascii_lowercase();
    const PRIVATE: [&str; 9] = [
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ];
    if PRIVATE
        .iter()
        .any(|p| domain == *p || domain.ends_with(&format!(".{p}")))
    {
        return true;
    }
    // `regexp:^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`：无点（单标签）域名。
    if domain.contains('.') {
        return false;
    }
    let b = domain.as_bytes();
    if b.is_empty() || !b[0].is_ascii_lowercase() {
        return false;
    }
    if b.len() == 1 {
        return true;
    }
    if b.len() > 63 || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `common/geodata.ParseIPRules` 单条规则，返回带包前缀的完整错误串：
/// `common/geodata: illegal ip rule: {原文} > {原因}`。官方 freedom 的
/// `finalRules[].ip` 走这套解析，写错的规则在 `-test` 阶段就该被拒。
/// `common/geodata.ParseDomainRules` 单条规则，返回 `common/geodata: illegal domain rule:
/// {原文} > {原因}`。官方对 `geosite:` 先展开成 `ext:geosite.dat:`，然后按
/// `ext:`/`ext-domain:`/`ext-site:` 判 geosite 规则（file/code/attrs 三段校验），
/// 其余走 custom 域名规则（只有 `dotless:` 含点才报错）。
fn check_geodata_domain_rule(raw: &str) -> Result<(), String> {
    let wrap = |inner: String| format!("common/geodata: illegal domain rule: {raw} > {inner}");
    let expanded = match raw.strip_prefix("geosite:") {
        Some(code) => format!("ext:geosite.dat:{code}"),
        None => raw.to_string(),
    };
    let pl = ["ext:", "ext-domain:", "ext-site:"]
        .iter()
        .find(|p| expanded.starts_with(**p))
        .map(|p| p.len());
    if let Some(pl) = pl {
        let Some((file, code_with_attrs)) = expanded[pl..].split_once(':') else {
            return Err(wrap("common/geodata: syntax error".into()));
        };
        if file.is_empty() {
            return Err(wrap("common/geodata: empty file".into()));
        }
        if code_with_attrs.ends_with('@') || code_with_attrs.contains("@@") {
            return Err(wrap("common/geodata: empty attr".into()));
        }
        let code = code_with_attrs.split('@').next().unwrap_or("");
        if code.is_empty() {
            return Err(wrap("common/geodata: empty code".into()));
        }
        return check_geodata_code(file, &code.to_uppercase()).map_err(wrap);
    }
    if let Some(substr) = expanded.strip_prefix("dotless:") {
        if substr.contains('.') {
            return Err(wrap(
                "common/geodata: substr in dotless rule should not contain a dot".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_geodata_ip_rule(raw: &str) -> Result<(), String> {
    check_final_rule_ip(raw)
}

fn check_final_rule_ip(raw: &str) -> Result<(), String> {
    let wrap = |inner: String| format!("common/geodata: illegal ip rule: {raw} > {inner}");
    let mut rest = raw;
    // `cutReversePrefix`：`!` 可重复，成对抵消。
    while let Some(r) = rest.strip_prefix('!') {
        rest = r;
    }
    // `geoip:` 先展开成 `ext:geoip.dat:`。
    let expanded = match rest.strip_prefix("geoip:") {
        Some(code) => format!("ext:geoip.dat:{code}"),
        None => rest.to_string(),
    };
    // 前缀按官方顺序找：`ext:` 在 `ext-ip:` 之前。
    let prefix = ["ext:", "ext-ip:"]
        .iter()
        .find(|p| expanded.starts_with(**p))
        .map(|p| p.len());
    if let Some(pl) = prefix {
        let Some((file, code)) = expanded[pl..].split_once(':') else {
            return Err(wrap("common/geodata: syntax error".into()));
        };
        if file.is_empty() {
            return Err(wrap("common/geodata: empty file".into()));
        }
        let mut code = code;
        while let Some(c) = code.strip_prefix('!') {
            code = c;
        }
        if code.is_empty() {
            return Err(wrap("common/geodata: empty code".into()));
        }
        return check_geodata_code(file, &code.to_uppercase()).map_err(wrap);
    }
    // `parseCIDR`：`net.ParseAddress` 会 trim 空格，只认 IP 字面量。
    let (ip_str, prefix_str) = match expanded.split_once('/') {
        Some((a, b)) => (a.trim(), b),
        None => (expanded.trim(), ""),
    };
    let Ok(ip) = ip_str.parse::<std::net::IpAddr>() else {
        return Err(wrap("common/geodata: unsupported address family".into()));
    };
    let max_prefix: u32 = if ip.is_ipv4() { 32 } else { 128 };
    if !prefix_str.is_empty() {
        let Ok(bits) = prefix_str.parse::<u32>() else {
            return Err(wrap(format!(
                "common/geodata: invalid CIDR prefix length: {prefix_str} > \
strconv.ParseUint: parsing \"{prefix_str}\": invalid syntax"
            )));
        };
        if bits > max_prefix {
            return Err(wrap(format!(
                "common/geodata: CIDR prefix length {bits} exceeds max {max_prefix}"
            )));
        }
    }
    Ok(())
}

/// `geodata.checkFile`：资产文件缺失 / 其中没有该 code 的官方文案。
fn check_geodata_code(file: &str, code: &str) -> Result<(), String> {
    let path = crate::conf::confpb::asset_path(file);
    if let Err(e) = std::fs::metadata(&path) {
        let why = match e.kind() {
            std::io::ErrorKind::NotFound => {
                format!("stat {}: no such file or directory", path.display())
            }
            std::io::ErrorKind::PermissionDenied => {
                format!("stat {}: permission denied", path.display())
            }
            _ => format!("stat {}: {e}", path.display()),
        };
        return Err(format!("common/geodata: failed to open {file} > {why}"));
    }
    match crate::conf::confpb::geo_file_has_code(file, code) {
        Ok(true) => Ok(()),
        _ => Err(format!(
            "common/geodata: failed to check code {code} from {file} > EOF"
        )),
    }
}

pub(crate) fn validate_out_protocol(o: &config::Outbound) -> Result<(), String> {
    let st = o.settings.clone().unwrap_or_default();
    let tag = o.tag.clone().unwrap_or_default();
    let wrap = |e: String| {
        let head = format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol {} > ",
            o.protocol
        );
        // 已经拼好的完整错误链（JSON 解析层的 `failed to load outbound detour config`）。
        if let Some(rest) = e.strip_prefix("RAW:") {
            return rest.to_string();
        }
        // `common/uuid`、`encoding/hex` 自带包前缀，不能再叠加 `infra/conf: `。
        if e.starts_with("common/") || e.starts_with("encoding/") {
            format!("{head}{e}")
        } else {
            format!("{head}infra/conf: {e}")
        }
    };
    // 官方 XHTTP 的 `downloadSettings` 校验发生在 stream settings 层，早于协议 handler，
    // 错误链里因此是 `failed to build stream settings for outbound detour`（批次 270）。
    if let Some(ss) = o.stream_settings.as_ref() {
        if let Err(e) = check_xhttp_download_settings(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
        if let Err(e) = check_xdrive_build(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
        if let Err(e) = check_kcp_build(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
        if let Err(e) = check_masque_warp(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
        // 官方 `StreamConfig.Build` 的 `hysteriaSettings`：version 必须为 2，
        // `udpIdleTimeout` 只能 0 或 2..=600，属 stream 层（早于协议 handler）。
        if let Some(hy) = ss.hysteria_settings.as_ref() {
            hy.validate().map_err(|e| {
                format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build Hysteria config. > infra/conf: {e}"
                )
            })?;
        }
    }
    // 官方 `infra/conf` 的 xdrive transport 前置条件（批次 299）：只允许 VLESS、必须带
    // 真实 `encryption`（`xray vlessenc` 生成）、必须启用 mux。这一组属 handler 层，
    // 必须排在 stream settings（含 xdrive 自身的 Build 校验）之后——否则配置里
    // `xdriveSettings` 本身非法时，两边会各报一条不同的错（批次 302 对拍抓到）。
    if o.stream_settings
        .as_ref()
        .and_then(|ss| ss.network.as_deref())
        == Some("xdrive")
    {
        if let Err(e) = check_xdrive_transport_out(o, &st) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > infra/conf: {e}"
            ));
        }
    }
    // v26.12.22：出站顶层 `mux` 已整体失效（改用 `settings.multiplex`），官方只在
    // detour 解码之后打一条提示，不再对它做任何校验。
    if o.mux.is_some() {
        warn_pending(
            "infra/conf: The legacy \"mux\" setting is ignored. To enable Multiplex for \
VLESS or VMess outbounds, use \"settings.multiplex\". If Multiplex is disabled, Xray will use \
ordinary outbound connections."
                .to_string(),
        );
    }
    match o.protocol.as_str() {
        "shadowsocks" => {
            // v26.12.22：`settings.servers` 已移除，官方在 `Build()` 第一行的迁移检查里
            // 直接返回，连协议弃用告警都来不及打。
            if st.servers.is_some() {
                return Err(wrap(
                    "common/errors: The feature Shadowsocks outbound \"settings.servers\" has been removed and migrated to flat \"settings\" (\"address\", \"port\", ... directly in \"settings\"). Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
            // 官方 `ShadowsocksClientConfig.Build` 第二行 `PrintNonRemovalDeprecatedFeatureWarning`，
            // 早于 port/password 检查，所以 handler 报错时这行 Warning 照样出现。
            warn_protocol("shadowsocks");
            let servers = out_servers(&st);
            let srv = &servers[0];
            if srv.port.unwrap_or(0) == 0 {
                return Err(wrap("Invalid Shadowsocks port.".into()));
            }
            if srv.password.clone().unwrap_or_default().is_empty() {
                return Err(wrap("Shadowsocks password is not specified.".into()));
            }
            let method = srv.method.clone().unwrap_or_default();
            if crate::ss2022::Method::parse(&method).is_none()
                && crate::shadowsocks::Method::parse(&method).is_none()
            {
                return Err(wrap(format!("unknown cipher method: {method}")));
            }
        }
        "trojan" => {
            // v26.12.22：`settings.servers` 已移除，迁移错误压过协议弃用告警。
            if st.servers.is_some() {
                return Err(wrap(
                    "common/errors: The feature Trojan outbound \"settings.servers\" has been removed and migrated to flat \"settings\" (\"address\", \"port\", ... directly in \"settings\"). Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
            // 官方 `TrojanClientConfig.Build` 第二行 `PrintNonRemovalDeprecatedFeatureWarning`，
            // 早于 port/password 的检查，所以 handler 报错时这行 Warning 照样出现。
            warn_protocol("trojan");
            let servers = out_servers(&st);
            let srv = &servers[0];
            if srv.port.unwrap_or(0) == 0 {
                return Err(wrap("Invalid Trojan port.".into()));
            }
            if srv.password.clone().unwrap_or_default().is_empty() {
                return Err(wrap("Trojan password is not specified.".into()));
            }
            // 官方 `TrojanClientConfig.Build`：password 之后才判 `flow`，且是已移除特性。
            if !srv.flow.as_deref().unwrap_or("").is_empty() {
                return Err(wrap(
                    "common/errors: The feature Flow for Trojan has been removed. Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
        }
        "vmess" => {
            // v26.12.22：`settings.vnext` 已移除，只剩扁平写法（address/port/id 在 settings 上）。
            if st.vnext.is_some() {
                return Err(wrap(
                    "common/errors: The feature VMess outbound \"settings.vnext\" has been removed and migrated to flat \"settings\" (\"address\", \"port\", ... directly in \"settings\"). Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
            // 官方 `VMessOutboundConfig.Build`：legacy vnext 检查后先 `Multiplex.Build()`，
            // 再打协议弃用告警，最后才 `uuid.ParseString(id)`。
            if let Some(mp) = st.multiplex.as_ref() {
                if let Err(e) = mp.check() {
                    return Err(wrap(e));
                }
            }
            let rec = &out_vnexts(&st)[0];
            check_uuid_official(&rec.users[0].id).map_err(wrap)?;
        }
        "socks" | "http" => {
            // v26.12.22：`settings.servers` 已移除，只剩扁平写法。
            let feature = if o.protocol == "socks" {
                "SOCKS"
            } else {
                "HTTP"
            };
            if st.servers.is_some() {
                return Err(wrap(format!(
                    "common/errors: The feature {feature} outbound \"settings.servers\" has been removed and migrated to flat \"settings\" (\"address\", \"port\", ... directly in \"settings\"). Please update your config(s) according to release note and documentation."
                )));
            }
        }
        "blackhole" => {
            // 官方 `BlackholeConfig.Build` 第一行就打弃用提示，成功路径同样可见。
            warn_protocol("blackhole");
            if let Some(r) = st.response.as_ref() {
                let kind = r.kind.clone().unwrap_or_default().to_ascii_lowercase();
                match kind.as_str() {
                    "none" | "" | "http" => {}
                    "custom" => {
                        let data = r.custom_response_data.clone().unwrap_or_default();
                        go_base64_check(&data).map_err(|e| {
                            wrap(format!("failed to decode custom response data: {e}"))
                        })?;
                    }
                    other => return Err(wrap(format!("unknown blackhole response: {other}"))),
                }
            }
        }
        "dns" => {
            let has_legacy = st.non_ip_query.is_some() || st.block_types.is_some();
            if has_legacy && st.rules.is_some() {
                return Err(wrap(
                    "legacy nonIPQuery and blockTypes cannot be mixed with rules".into(),
                ));
            }
            if has_legacy {
                let mode = st.non_ip_query.clone().unwrap_or_default();
                let mode = if mode.is_empty() {
                    "reject".to_string()
                } else {
                    mode
                };
                if !matches!(mode.as_str(), "reject" | "drop" | "skip") {
                    return Err(wrap(format!("unknown nonIPQuery: {mode}")));
                }
                for q in st.block_types.clone().unwrap_or_default() {
                    if !(0..=65535).contains(&q) {
                        return Err(wrap(format!("legacy blockTypes qType out of range: {q}")));
                    }
                }
                warn_pending(
                    "common/errors: This feature \"nonIPQuery\" and \"blockTypes\" is deprecated, will be removed soon and being migrated to \"rules\". Please update your config(s) according to release note and documentation before removal."
                        .to_string(),
                );
            }
        }
        "wireguard" => {
            // 官方 `WireGuardConfig.Build` 无条件跑 `ParseWireGuardKey(c.SecretKey)`：缺省/空串
            // 直接报 `key must not be empty`；64 位 hex 走 hex 路径，其余走 RawStd/RawURL。
            // secretKey 的错误文案带 Go `errors.New("…%w", err)` 的格式化残留 `%w`。
            let secret = st.secret_key.as_deref().unwrap_or_default();
            if let Some(e) = parse_wireguard_key_error(secret) {
                return Err(wrap(format!(
                    "invalid WireGuard secret key: %winfra/conf: {e}"
                )));
            }
            for peer in st.peers.clone().unwrap_or_default() {
                // 官方只有非空 key 才会解析（`if c.PublicKey != "" { … }`）。
                for key in [
                    peer.public_key.clone(),
                    peer.pre_shared_key.clone().unwrap_or_default(),
                ]
                .into_iter()
                .filter(|k| !k.is_empty())
                {
                    if let Some(e) = parse_wireguard_key_error(&key) {
                        return Err(wrap(e));
                    }
                }
            }
            // 官方 `createWireguardDevice`：`!NoKernelTun && kernelTunSupported` 时打
            // 「Using kernel TUN」，其余打 built-in；rxray 只有用户态 netstack，恒走 built-in。
            warn_create_phase("proxy/wireguard: Using built-in TCP/IP stack".to_string());
        }
        "freedom" => {
            if st.ips_blocked.is_some() {
                warn_pending(
                    "infra/conf: The feature \"ipsBlocked\" has been removed and migrated to \"firewall\". Please update your config(s) according to release note and documentation."
                        .to_string(),
                );
            }
            let strategy = match st.target_strategy.clone().unwrap_or_default() {
                s if s.is_empty() => st.domain_strategy.clone().unwrap_or_default(),
                s => s,
            };
            if !is_domain_strategy(&strategy) {
                return Err(wrap(format!("unsupported domain strategy: {strategy}")));
            }
            // `Int32Range` 的解析失败发生在 JSON 层，链首换成了 load detour。
            let range_head = format!(
                "RAW:infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol freedom > infra/conf: \
Invalid integer range, expected either string of form \"1-2\" or plain integer."
            );
            if let Some(f) = st.fragment.as_ref() {
                deprecated_feature_before_removal(
                    "\"fragment\" in Freedom",
                    "\"fragment\" in \"streamSettings.finalmask.tcp\"",
                );
                let packets = f.packets.clone().unwrap_or_default().to_ascii_lowercase();
                match packets.as_str() {
                    // `tlshello`（TLS Hello 分段）与空（整条 TCP 流分段）都合法。
                    "tlshello" | "" => {}
                    other => {
                        let (from, _) = freedom_range_string(other)
                            .map_err(|e| wrap(format!("Invalid PacketsFrom > {e}")))?;
                        if from == 0 {
                            return Err(wrap("PacketsFrom can't be 0".into()));
                        }
                    }
                }
                let Some(length) = f.length.as_ref() else {
                    return Err(wrap("Length can't be empty".into()));
                };
                let (min, _) = freedom_range_value(length).map_err(|_| wrap(range_head.clone()))?;
                if min == 0 {
                    return Err(wrap("LengthMin can't be 0".into()));
                }
                let Some(interval) = f.interval.as_ref() else {
                    return Err(wrap("Interval can't be empty".into()));
                };
                freedom_range_value(interval).map_err(|_| wrap(range_head.clone()))?;
                if let Some(ms) = f.max_split.as_ref() {
                    freedom_range_value(ms).map_err(|_| wrap(range_head.clone()))?;
                }
            }
            if st.noise.is_some() {
                return Err(wrap(
                    "common/errors: The feature noise = { ... } has been removed and migrated to noises = [ { ... } ]. Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
            if let Some(list) = st.noises.as_ref() {
                deprecated_feature_before_removal(
                    "\"noises\" in Freedom",
                    "\"noise\" in \"streamSettings.finalmask.udp\"",
                );
                for n in list {
                    let kind = n.kind.clone().unwrap_or_default();
                    let packet = n.packet.clone().unwrap_or_default();
                    match kind.as_str() {
                        "rand" => {
                            let (min, _) = freedom_range_string(packet.trim()).map_err(|e| {
                                wrap(format!("invalid value for rand Length > {e}"))
                            })?;
                            if min == 0 {
                                return Err(wrap("rand lengthMin or lengthMax cannot be 0".into()));
                            }
                        }
                        "str" => {}
                        "hex" => {
                            go_hex_check(&packet)
                                .map_err(|e| wrap(format!("Invalid hex string > {e}")))?;
                        }
                        "base64" => {
                            go_base64_url_check(&packet)
                                .map_err(|e| wrap(format!("Invalid base64 string > {e}")))?;
                        }
                        _ => {
                            return Err(wrap(
                                "Invalid packet, only rand/str/hex/base64 are supported".into(),
                            ))
                        }
                    }
                    if let Some(d) = n.delay.as_ref() {
                        freedom_range_value(d).map_err(|_| wrap(range_head.clone()))?;
                    }
                }
            }
            // 官方先 `SplitHostPort` 再解析端口，两层错误都用 `.Base(err)` 二次拼接。
            // 官方 `freedom.FinalRuleConfig.Build`：action 先判（`strings.ToLower` 比较，
            // 报错回显**原文**），再 `ip` 逐条解析，最后才是 delay/logLevel 的 block 限定。
            // 26.12.22：`firewall` 是 `finalRules` 的新名字；两者都给时官方只用 `firewall`。
            let fw_rules = st.firewall.as_ref().or(st.final_rules.as_ref());
            if let Some(rules) = fw_rules {
                for r in rules {
                    let raw_action = r.action.clone().unwrap_or_default();
                    let block = match raw_action.to_lowercase().as_str() {
                        "allow" => false,
                        "block" => true,
                        _ => return Err(wrap(format!("unknown action: {raw_action}"))),
                    };
                    for one in &r.ip {
                        check_final_rule_ip(one).map_err(wrap)?;
                    }
                    // `blockDelay` 先迁移成 `delay`（官方同时打弃用告警），再看 block 限定。
                    let delay = r.delay.is_some() || r.block_delay.is_some();
                    let has_level = r.log_level.as_deref().is_some_and(|s| !s.is_empty());
                    if !block && (delay || has_level || r.reply.is_some()) {
                        return Err(wrap(
                            "delay, logLevel and reply are only supported for firewall action block".into(),
                        ));
                    }
                    // block 规则的 `reply`：`none`/`http` 直接通过，`custom` 要校验 base64，
                    // 其余取值报 `unknown firewall reply: <原文小写>`。
                    if block {
                        if let Some(rep) = r.reply.as_ref() {
                            let kind = rep.kind.clone().unwrap_or_default().to_lowercase();
                            match kind.as_str() {
                                "" | "none" | "http" => {}
                                "custom" => {
                                    let data = rep.custom_response_data.clone().unwrap_or_default();
                                    if let Some(pos) =
                                        go_b64_corrupt_index(data.as_bytes(), false, true)
                                    {
                                        return Err(wrap(format!(
                                            "failed to decode custom reply data: illegal base64 data at input byte {pos}"
                                        )));
                                    }
                                }
                                other => {
                                    return Err(wrap(format!("unknown firewall reply: {other}")))
                                }
                            }
                        }
                    }
                    if block && has_level {
                        let level = r.log_level.clone().unwrap_or_default().to_lowercase();
                        match level.as_str() {
                            "" | "info" | "none" | "debug" | "warning" | "error" => {}
                            other => {
                                return Err(wrap(format!("unknown firewall.logLevel: {other}")))
                            }
                        }
                    }
                }
            }
            // 官方 `buildFinalRule` 对仍在用 `blockDelay` 的规则逐条提示迁移到 `delay`。
            if let Some(redirect) = st.redirect.as_deref().filter(|v| !v.is_empty()) {
                let (host, port) = go_split_host_port(redirect).map_err(|e| {
                    wrap(format!("invalid redirect address: {redirect}: {e} > {e}"))
                })?;
                go_port_from_string(&port)
                    .map_err(|e| wrap(format!("invalid redirect port: {redirect}: {e} > {e}")))?;
                let _ = host;
            }
        }
        "vless" => {
            // v26.12.22：`settings.vnext` 已移除，只剩扁平写法。
            if st.vnext.is_some() {
                return Err(wrap(
                    "common/errors: The feature VLESS outbound \"settings.vnext\" has been removed and migrated to flat \"settings\" (\"address\", \"port\", ... directly in \"settings\"). Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
            // 官方 `VLessOutboundConfig.Build` 紧接着调 `c.Multiplex.Build()`，
            // 所以 multiplex 的归一错误早于 `uuid.ParseString` 与 flow/encryption 校验。
            if let Some(mp) = st.multiplex.as_ref() {
                if let Err(e) = mp.check() {
                    return Err(wrap(e));
                }
            }
            let rec = &out_vnexts(&st)[0];
            // 简化写法（顶层 `address`）下官方在用户循环里调 `c.Reverse.Build()`，
            // 位置早于 `uuid.ParseString`：`reverse` 存在但 `tag` 缺失/为空就报这条。
            if st.address.is_some() {
                if let Some(rev) = st.reverse.as_ref() {
                    if rev.tag.as_deref().unwrap_or_default().is_empty() {
                        return Err(wrap("VLESS reverse: \"tag\" can't be empty".into()));
                    }
                    // `VLessReverseConfig.Build` 随后调 `SniffingConfig.Build`，顺序固定：
                    // `destOverride`（只认固定几个名字，大小写不敏感）→ `domainsExcluded` →
                    // `ipsExcluded`（后两者走 geodata 规则解析）。JSON 里的键序不影响这个顺序。
                    let str_list = |name: &str| -> Vec<String> {
                        let mut out = Vec::new();
                        if let Some(obj) = rev.sniffing.as_ref().and_then(|v| v.as_object()) {
                            for (k, v) in obj {
                                if !k.eq_ignore_ascii_case(name) {
                                    continue;
                                }
                                // `StringList` 既接受单个字符串也接受数组。
                                match v {
                                    serde_json::Value::String(s) => out.push(s.clone()),
                                    serde_json::Value::Array(a) => out.extend(
                                        a.iter().filter_map(|x| x.as_str().map(str::to_string)),
                                    ),
                                    _ => {}
                                }
                            }
                        }
                        out
                    };
                    for p in str_list("destOverride") {
                        let ok = matches!(
                            p.to_ascii_lowercase().as_str(),
                            "http"
                                | "tls"
                                | "https"
                                | "ssl"
                                | "quic"
                                | "fakedns"
                                | "fakedns+others"
                        );
                        if !ok {
                            return Err(wrap(format!(
                                "VLESS reverse: invalid \"sniffing\" config > infra/conf: unknown protocol: {p}"
                            )));
                        }
                    }
                    for r in str_list("domainsExcluded") {
                        if let Err(e) = check_geodata_domain_rule(&r) {
                            return Err(wrap(format!(
                                "VLESS reverse: invalid \"sniffing\" config > {e}"
                            )));
                        }
                    }
                    for r in str_list("ipsExcluded") {
                        if let Err(e) = check_final_rule_ip(&r) {
                            return Err(wrap(format!(
                                "VLESS reverse: invalid \"sniffing\" config > {e}"
                            )));
                        }
                    }
                }
            }
            let user = &rec.users[0];
            check_uuid_official(&user.id).map_err(wrap)?;
            let flow = if user.flow.is_empty() {
                st.flow.clone().unwrap_or_default()
            } else {
                user.flow.clone()
            };
            match flow.as_str() {
                "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => {}
                other => {
                    return Err(wrap(format!(
                        "VLESS users: \"flow\" doesn't support \"{other}\" in this version"
                    )))
                }
            }
            let enc = user
                .encryption
                .clone()
                .or_else(|| st.encryption.clone())
                .unwrap_or_default();
            if enc != "none" {
                if enc.is_empty() {
                    return Err(wrap(
                        "VLESS users: please add/set \"encryption\":\"none\"".into(),
                    ));
                }
                // VLESS Encryption（`xray vlessenc` 生成的 `mlkem768x25519plus.*`）
                // 在 xdrive 下是合法值；数据面尚未实现，交由 `check_xdrive_transport_out`
                // 在 xdrive 场景统一拒绝（批次 299）。
                if !enc.starts_with("mlkem768x25519plus.") {
                    return Err(wrap(format!(
                        "VLESS users: unsupported \"encryption\": {enc}"
                    )));
                }
            }
        }
        _ => {}
    }
    // 官方 `infra/conf` 在出站 handler 构建成功后、`validateXDrive` 之前提示：
    // XHTTP 传输上再叠 VLESS Multiplex 会与 XMUX 抢连接，只认 `maxInnerConns != 0`
    // （`NormalizeConfig` 归一后：仅 `xudpMaxInnerConns` 开池不算）。
    if matches!(o.protocol.as_str(), "vless" | "vmess")
        && o.stream_settings
            .as_ref()
            .and_then(|s| s.network.as_deref())
            == Some("xhttp")
        && st
            .multiplex
            .as_ref()
            .map(|m| m.max_inner_conns.unwrap_or(0) != 0)
            .unwrap_or(false)
    {
        warn_pending("infra/conf: ATTENTION: Using VLESS Multiplex over XHTTP XMUX".to_string());
    }
    // 官方 `validateOutboundTransportSecurity`：`streamSettings.security` 为空时，vless
    // （`encryption` 为空或 `none`）与 trojan 的服务器必须是非公网地址或私有域名。
    // 这条在 handler 构建之后执行，错误链只有 config 层（没有 `failed to build outbound handler`）。
    let security = o
        .stream_settings
        .as_ref()
        .and_then(|s| s.security.clone())
        .unwrap_or_default();
    // 官方判的是 `StreamSettings.SecurityType == ""`，`security: "none"` 与缺省等价（批次 360）。
    if security.is_empty() || security.eq_ignore_ascii_case("none") {
        let cfg_wrap = |msg: &str| {
            format!(
                "infra/conf: failed to build outbound config with tag {tag} > infra/conf: {msg}"
            )
        };
        match o.protocol.as_str() {
            "vless" => {
                let enc = st.encryption.clone().unwrap_or_default();
                if enc.is_empty() || enc == "none" {
                    let addr = out_vnexts(&st).first().and_then(|v| v.address.clone());
                    if requires_transport_security(addr.as_deref()) {
                        // 官方在 stream 构建时就打了 transport 弃用提示（批次 327）。
                        // transport 弃用提示已由出站循环按官方顺序（stream → 协议）打过。
                        return Err(cfg_wrap(
                            "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain",
                        ));
                    }
                }
            }
            "trojan" => {
                let addr = out_servers(&st).first().and_then(|s| s.address.clone());
                if requires_transport_security(addr.as_deref()) {
                    // transport 弃用提示已由出站循环按官方顺序（stream → 协议）打过。
                    return Err(cfg_wrap(
                        "trojan without TLS is prohibited unless the server address is a private IP or domain",
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Go `encoding/json` 报错里的「值的 JSON 类型」措辞。
pub(crate) fn go_json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// 反序列化期数值字面量（Go 报错里带原样数字，例如 `number 1.5`）。
pub(crate) fn go_json_number(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(crate) fn strategy_parse_err(msg: &str) -> String {
    format!(
        "infra/conf: failed to build routing configuration > \
infra/conf: failed to parse to strategy config. > {msg}"
    )
}

/// 官方 `duration.Duration` 的两条路：字符串走 `time.ParseDuration`，其余报
/// `invalid duration: <%v>`。
pub(crate) fn go_duration_field(v: &serde_json::Value) -> Result<(), String> {
    match v.as_str() {
        Some(s) => crate::godur::parse_duration(s).map(|_| ()),
        None => Err(format!(
            "invalid duration: {}",
            crate::godur::format_value(v)
        )),
    }
}

/// 复刻 `strategyLeastLoadConfig` 的 JSON 解码错误（字段路径 + Go 类型名）。
pub(crate) fn validate_least_load_settings(
    settings: Option<&serde_json::Value>,
) -> Result<(), String> {
    let Some(v) = settings else {
        return Ok(());
    };
    if v.is_null() {
        return Ok(());
    }
    let Some(obj) = v.as_object() else {
        return Err(strategy_parse_err(&format!(
            "json: cannot unmarshal {} into Go value of type conf.strategyLeastLoadConfig",
            go_json_kind(v)
        )));
    };
    for (k, val) in obj {
        match k.as_str() {
            "costs" => {
                let Some(arr) = val.as_array() else {
                    return Err(strategy_parse_err(&format!(
                        "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.costs of type []*router.StrategyWeight",
                        go_json_kind(val)
                    )));
                };
                for (i, item) in arr.iter().enumerate() {
                    let Some(cost) = item.as_object() else {
                        return Err(strategy_parse_err(&format!(
                            "json: cannot unmarshal {} into strategyLeastLoadConfig.costs.{i} of type router.StrategyWeight",
                            go_json_kind(item)
                        )));
                    };
                    for (ck, cv) in cost {
                        let ty = match ck.as_str() {
                            "regexp" => "bool",
                            "match" => "string",
                            "value" => "float32",
                            _ => continue,
                        };
                        let ok = match ck.as_str() {
                            "regexp" => cv.is_boolean(),
                            "match" => cv.is_string(),
                            "value" => cv.is_number(),
                            _ => true,
                        };
                        if !ok {
                            return Err(strategy_parse_err(&format!(
                                "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.costs.{i}.{ck} of type {ty}",
                                go_json_kind(cv)
                            )));
                        }
                    }
                }
            }
            "baselines" => {
                let Some(arr) = val.as_array() else {
                    return Err(strategy_parse_err(&format!(
                        "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.baselines of type []duration.Duration",
                        go_json_kind(val)
                    )));
                };
                for item in arr {
                    go_duration_field(item).map_err(|e| strategy_parse_err(&e))?;
                }
            }
            "maxRTT" => go_duration_field(val).map_err(|e| strategy_parse_err(&e))?,
            "expected" => {
                let bad = match val {
                    serde_json::Value::Number(n) => n
                        .as_i64()
                        .map(|i| i < i32::MIN as i64 || i > i32::MAX as i64)
                        .unwrap_or(true),
                    _ => true,
                };
                if bad {
                    let lit = go_json_number(val);
                    let what = match lit {
                        Some(l) => format!("number {l}"),
                        None => go_json_kind(val).to_string(),
                    };
                    return Err(strategy_parse_err(&format!(
                        "json: cannot unmarshal {what} into Go struct field \
strategyLeastLoadConfig.expected of type int32"
                    )));
                }
            }
            "tolerance" if !val.is_number() => {
                return Err(strategy_parse_err(&format!(
                    "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.tolerance of type float64",
                    go_json_kind(val)
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// 官方 `strategyEmptyConfig`：空结构体，settings 写成非对象（且非 null）时
/// `json.Unmarshal` 报类型错误；对象里的未知字段被忽略。
pub(crate) fn validate_empty_strategy_settings(
    settings: Option<&serde_json::Value>,
) -> Result<(), String> {
    match settings {
        None | Some(serde_json::Value::Null) | Some(serde_json::Value::Object(_)) => Ok(()),
        Some(v) => Err(strategy_parse_err(&format!(
            "json: cannot unmarshal {} into Go value of type conf.strategyEmptyConfig",
            go_json_kind(v)
        ))),
    }
}

pub(crate) fn validate_balancer_strategy(
    st: &crate::config::BalancerStrategy,
) -> Result<(), String> {
    let kind = st.kind.clone().unwrap_or_default().to_ascii_lowercase();
    match kind.as_str() {
        // 空 type 在建配置时被改写成 random，settings 仍按 `strategyEmptyConfig` 解码。
        "" | "random" | "leastping" | "roundrobin" => {
            validate_empty_strategy_settings(st.settings.as_ref())
        }
        "leastload" => validate_least_load_settings(st.settings.as_ref()),
        other => Err(format!(
            "infra/conf: failed to build routing configuration > \
infra/conf: unknown balancing strategy: {other}"
        )),
    }
}

/// 官方 `app/router` 建 server 期：规则必须至少有一个「匹配字段」，balancerTag 必须存在。
///
/// 这一步在 `core.New` 里排在 `app/dns` 之后，所以单独暴露给 boot，由它按官方顺序
/// 在 DNS 建客户端之后再报。
pub(crate) fn router_create_error(cfg: &Config) -> Option<String> {
    let routing = cfg.routing.as_ref()?;
    // 官方 `Router.Build` 先编译 `routing.script` 再建规则：文件名不是 `.lua`
    // （例如内联脚本正文）会直接让建 server 失败。
    if let Some(script) = routing.script.as_deref().filter(|s| !s.is_empty()) {
        if let Err(e) = crate::app::dnsconf::lua_script_load(script) {
            return Some(format!(
                "main: failed to create server > app/router: failed to prepare routing script > {e}"
            ));
        }
    }
    let balancer_tags: Vec<String> = routing.balancers.iter().map(|b| b.tag.clone()).collect();
    for rule in &routing.rules {
        let has_field = !rule.domain.is_empty()
            || !rule.domains.is_empty()
            || !rule.ip.is_empty()
            || rule.port.is_some()
            || !rule.network.is_empty()
            || !rule.source.is_empty()
            || !rule.source_ip.is_empty()
            || !rule.local_ip.is_empty()
            || rule.local_port.is_some()
            || !rule.user.is_empty()
            || !rule.protocol.is_empty()
            || !rule.process.is_empty()
            || !rule.local_os.is_empty()
            || rule
                .inbound_tag
                .as_ref()
                .map(|v| !v.is_empty())
                .unwrap_or(false)
            || !rule.attrs.is_empty();
        if !has_field {
            return Some(
                "main: failed to create server > app/router: this rule has no effective fields"
                    .to_string(),
            );
        }
        // 官方 `RouterRule.Build` 的 `switch`：`outboundTag` 非空时直接用它，
        // `balancerTag` 整个被忽略（不再查 balancer 是否存在）。所以只有「只写了
        // balancerTag」的规则才会走到 balancer 查找。
        let has_outbound = rule
            .outbound_tag
            .as_deref()
            .map(|t| !t.is_empty())
            .unwrap_or(false);
        if !has_outbound {
            if let Some(bal) = rule.balancer_tag.as_deref().filter(|b| !b.is_empty()) {
                if !balancer_tags.iter().any(|t| t == bal) {
                    return Some(format!(
                        "main: failed to create server > app/router: balancer {bal} not found"
                    ));
                }
            }
        }
    }
    None
}

pub(crate) fn validate_config(cfg: &Config) -> Result<(), String> {
    // `core.New`（建 handler/server）阶段的错误要等**所有配置层检查**跑完才报：
    // 官方 `-test` 先 `Config.Build` 完全部 inbounds/outbounds，再做一次 core 构造。
    // 所以这里先收集，函数末尾统一返回。
    let mut pending_create: Option<String> = None;
    // 官方 `xray.go` 的 `Config.Build` 里 `api` 是最先被构建的配置段（实测连 `reverse`、
    // 全局 `transport`、`observatory`、`burstObservatory` 的错误都盖不住它）；
    // `APIConfig.Build` 只校验一件事：`tag` 不能为空（`services` 写未知服务反而放行）。
    if let Some(api) = cfg.api.as_ref() {
        if api.tag.as_deref().unwrap_or("").is_empty() {
            return Err("infra/conf: failed to build API configuration > \
infra/conf: API tag can't be empty."
                .to_string());
        }
    }
    // 官方 `Config.Build` 的检查顺序（26.11.9 xray.go）：`reverse`(673) →
    // `observatory`(689) → `burstObservatory`(697) → `Global transport`(730) →
    // 入站构建(735)。前面任何一条命中都会盖住后面入站/路由的错误，所以这些
    // 「配置段整体被移除/缺必填」的检查必须放在函数最前面，不能跟着入站循环走。
    if cfg.reverse.is_some() {
        return Err(
            "common/errors: The feature \"legacy reverse\" has been removed and migrated to \"VLESS Reverse Proxy\". Please update your config(s) according to release note and documentation."
                .to_string(),
        );
    }
    // 官方 `BurstObservatoryConfig.Build`：没有 `pingConfig`（或为 null）直接报。
    if let Some(bo) = cfg.burst_observatory.as_ref() {
        let has_ping = bo
            .as_object()
            .and_then(|o| o.get("pingConfig"))
            .map(|v| !v.is_null())
            .unwrap_or(false);
        if !has_ping {
            return Err(
                "infra/conf: failed to build burst observatory configuration > \
infra/conf: BurstObservatory requires a valid pingConfig"
                    .to_string(),
            );
        }
    }
    // 官方 `Config.Build`：`len(c.Transport) > 0` 即报全局传输配置已移除。
    if let Some(t) = cfg.transport.as_ref() {
        if t.as_object().is_some_and(|o| !o.is_empty()) {
            return Err(
                "common/errors: The feature Global transport config has been removed and migrated to streamSettings in inbounds and outbounds. Please update your config(s) according to release note and documentation."
                    .to_string(),
            );
        }
    }
    // 官方 `infra/conf/xray.go:623` 在入站之前先 Build `metrics`，`MetricsConfig.Build`
    // 对「tag 与 listen 都不写」直接报（`infra/conf/metrics.go:11-13`）。
    if let Some(m) = cfg.metrics.as_ref() {
        let empty = |v: &Option<String>| v.as_deref().map(|s| s.is_empty()).unwrap_or(true);
        if empty(&m.tag) && empty(&m.listen) {
            return Err("infra/conf: failed to build metrics configuration > \
infra/conf: Metrics must have a tag or listen address."
                .to_string());
        }
    }
    // 官方 `-test` 允许「只有出站」的配置（构建完出站就报 Configuration OK），
    // 所以这里不再要求至少一个入站；`run` 阶段另有检查。
    let known_in = [
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "socks",
        "http",
        "mixed",
        "dokodemo-door",
        "tunnel",
        "tun",
        "wireguard",
        "masque",
        "hysteria",
    ];
    let mut tags: Vec<String> = Vec::new();
    // create 期才报的重复 tag（见入站循环里的说明）。
    let mut dup_inbound: Option<String> = None;
    for (in_idx, i) in cfg.inbounds.iter().enumerate() {
        // 官方 Build 顺序实测：端口/listen 校验先于协议识别（`inbounds:[null]` 报的是
        // Listen on AnyIP，不是 unknown config id）。
        if !i.protocol_is("tun") {
            let tag0 = i.tag.clone().unwrap_or_default();
            if i.port.is_none() {
                let kind =
                    crate::conf::jsonspan::classify_listen(i.listen.as_deref().unwrap_or(""));
                let msg = if matches!(kind, crate::conf::jsonspan::ListenKind::Empty) {
                    "infra/conf: Listen on AnyIP but no Port(s) set in InboundDetour."
                } else {
                    "infra/conf: Listen on specific ip without port in InboundDetour."
                };
                if !matches!(kind, crate::conf::jsonspan::ListenKind::UnixSocket) {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {tag0} > {msg}"
                    ));
                }
            }
            let listen = i.listen.as_deref().unwrap_or("");
            if let crate::conf::jsonspan::ListenKind::Domain(d) =
                crate::conf::jsonspan::classify_listen(listen)
            {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag0} > \
infra/conf: unable to listen on domain address: {d}"
                ));
            }
        }
        // 官方入站 `StreamSettings.Build` 同样做 `downloadSettings` 校验，错误链是
        // `failed to build inbound config with tag`（批次 271 实测）。
        if let Some(iss) = i.stream_settings.as_ref() {
            if let Err(e) = check_xhttp_download_settings(iss) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > {e}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
            if let Err(e) = check_kcp_build(iss) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > {e}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
            if let Err(e) = check_xdrive_build(iss) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > {e}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
        }
        if !known_in.contains(&i.protocol_lower().as_str()) {
            return Err(format!(
                "infra/conf: failed to build inbound config with tag {} > \
infra/conf: failed to load inbound detour config for protocol {} > \
infra/conf: unknown config id: {}",
                i.tag.clone().unwrap_or_default(),
                i.protocol,
                i.protocol_lower()
            ));
        }
        // 官方 `transport_sockopt.go` 先校验 `domainStrategy` 再校验 `addressPortStrategy`：
        // 两者都填错时先报 domain（实测），错误链比出站少一层。
        if let Some(ss) = i.stream_settings.as_ref() {
            check_sockopt_domain_in(&i.tag.clone().unwrap_or_default(), ss)?;
        }
        // 官方同样校验入站的 `sockopt.addressPortStrategy`，错误链比出站少一层
        // （`failed to build inbound config with tag X > infra/conf: Failed to build sockopt. > ...`）。
        if let Some(v) = i
            .stream_settings
            .as_ref()
            .and_then(|s| s.sockopt.as_ref())
            .and_then(|s| s.address_port_strategy.as_deref())
        {
            let known = [
                "",
                "none",
                "srvportonly",
                "srvaddressonly",
                "srvportandaddress",
                "txtportonly",
                "txtaddressonly",
                "txtportandaddress",
            ];
            if !known.contains(&v.to_ascii_lowercase().as_str()) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > \
infra/conf: Failed to build sockopt. > \
infra/conf: unsupported address and port strategy: {v}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
        }
        // 官方 `InboundDetourConfig.Build` 先建 streamSettings，再建协议 handler。
        if let Some(ss) = i.stream_settings.as_ref() {
            let who = format!(
                "inbound {}",
                i.tag.clone().unwrap_or_else(|| i.protocol.clone())
            );
            let mask_prefix = format!(
                "infra/conf: failed to build inbound config with tag {}",
                i.tag.clone().unwrap_or_default()
            );
            check_stream(&who, &mask_prefix, ss)?;
            check_inbound_filter(
                &i.protocol,
                &i.tag.clone().unwrap_or_else(|| i.protocol.clone()),
                ss,
                &mask_prefix,
            )?;
        }
        // 官方 `SniffingConfig.Build`：`destOverride` 只认固定几个名字（大小写不敏感），
        // 且这段在 streamSettings 之后、协议 handler 之前跑。
        if let Some(sn) = i.sniffing.as_ref() {
            for p in &sn.dest_override {
                let ok = matches!(
                    p.to_ascii_lowercase().as_str(),
                    "http" | "tls" | "https" | "ssl" | "quic" | "fakedns" | "fakedns+others"
                );
                if !ok {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {} > \
infra/conf: failed to build sniffing config > infra/conf: unknown protocol: {p}",
                        i.tag.clone().unwrap_or_default()
                    ));
                }
            }
            // 官方 `SniffingConfig.Build` 之后依次是 `domainsExcluded` → `ipsExcluded`
            // 的 geodata 规则解析，报错链同样是三层包装。
            let sniff_err = |e: &str| {
                format!(
                    "infra/conf: failed to build inbound config with tag {} > \
infra/conf: failed to build sniffing config > {e}",
                    i.tag.clone().unwrap_or_default()
                )
            };
            for r in &sn.domains_excluded {
                if let Err(e) = check_geodata_domain_rule(r) {
                    return Err(sniff_err(&e));
                }
            }
            for r in &sn.ips_excluded {
                if let Err(e) = check_final_rule_ip(r) {
                    return Err(sniff_err(&e));
                }
            }
        }
        // 官方 `InboundDetourConfig.Build` 的顺序是 streamSettings（transport → TLS）→
        // handler，所以 transport 与 REALITY 的告警都早于协议 handler 校验：handler 失败
        // （如 vless 空 uuid）时这些 Warning 已经落盘。此前放在实体校验末尾，导致失败
        // 路径整段丢行（fuzz 991003 等）。
        warn_transport(i.stream_settings.as_ref());
        warn_reality_target(i);
        warn_reality_port(i);
        // 官方 `StreamSettings.Build` 在协议 handler 之前跑：`hysteriaSettings` 的
        // version 校验（`Failed to build Hysteria config.`）因此会先于 vless 的
        // `decryption` 校验报出（实测 `protocol:vless` 且缺 decryption 时先报 hysteria）。
        if !i.protocol_is("hysteria") {
            if let Some(hy) = i
                .stream_settings
                .as_ref()
                .and_then(|s| s.hysteria_settings.as_ref())
            {
                hy.validate().map_err(|e| {
                    format!(
                        "infra/conf: failed to build inbound config with tag {} > \
infra/conf: Failed to build Hysteria config. > infra/conf: {e}",
                        i.tag.clone().unwrap_or_default()
                    )
                })?;
            }
        }
        // 官方 VLESS 入站在 Build 期就校验 fallbacks，错误链带三层包装。
        if i.protocol_is("vless") {
            let tag = i.tag.clone().unwrap_or_default();
            let fallbacks = i
                .settings
                .as_ref()
                .map(|s| s.fallbacks.clone())
                .unwrap_or_default();
            // 官方 `proxy/vless` 的 `Build`：先逐用户拒绝 `encryption`，再校验 `decryption`，
            // 最后才校验 fallback 项本身。
            let st = i.settings.clone().unwrap_or_default();
            let handler_err = |e: &str| {
                format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol vless > infra/conf: {e}"
                )
            };
            if let Some(f) = st.flow.as_deref().filter(|f| !f.is_empty()) {
                if f != "xtls-rprx-vision" {
                    return Err(handler_err(&format!(
                        "VLESS \"settings.flow\" doesn't support \"{f}\" in this version"
                    )));
                }
            }
            for u in st.users.iter().chain(st.clients.iter()) {
                // 官方每个用户都过 `uuid.ParseString`：短名派生、32..=36 解析、其余报
                // `common/uuid: invalid UUID: `（空串也是这条，末尾带空格）。
                check_uuid_official(&u.id).map_err(|e| {
                    format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol vless > {e}"
                    )
                })?;
                if u.flow.is_empty() || u.flow == "xtls-rprx-vision" {
                } else {
                    return Err(handler_err(&format!(
                        "VLESS users: \"flow\" doesn't support \"{}\" in this version",
                        u.flow
                    )));
                }
                if !u.encryption.as_deref().unwrap_or("").is_empty() {
                    return Err(handler_err(
                        "VLESS users: \"encryption\" should not be in inbound settings",
                    ));
                }
                // 官方 client 循环的顺序是 flow → testseed → encryption → reverse：
                // `reverse.tag` 为空先报，`reverse` 带 `sniffing` 再报（入站侧不允许）。
                if let Some(rev) = u.reverse.as_ref() {
                    if rev.tag.as_deref().unwrap_or_default().is_empty() {
                        return Err(handler_err(
                            "VLESS users: \"tag\" can't be empty for \"reverse\"",
                        ));
                    }
                    if rev.sniffing.is_some() {
                        return Err(handler_err(
                            "VLESS users: inbound's \"reverse\" can't have \"sniffing\"",
                        ));
                    }
                }
            }
            let dec = st.decryption.clone().unwrap_or_default();
            if crate::confpb::parse_mlkem(&dec, true).is_none() && dec != "none" {
                let e = if dec.is_empty() {
                    "VLESS settings: please add/set \"decryption\":\"none\"".to_string()
                } else {
                    format!("VLESS settings: unsupported \"decryption\": {dec}")
                };
                return Err(handler_err(&e));
            }
            if dec != "none" && !st.fallbacks.is_empty() {
                return Err(handler_err(
                    "VLESS settings: \"fallbacks\" can not be used together with \"decryption\"",
                ));
            }
            validate_fallbacks(&fallbacks).map_err(|e| {
                format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol vless > infra/conf: {e}"
                )
            })?;
            // 官方的 xdrive 对 VLESS `decryption` 的要求晚于 `decryption` 合法性
            // （`please add/set ...`）与 fallbacks 校验，且错误链只到 inbound config 层
            // （实测不带 `failed to build inbound handler for protocol vless` 段）。
            if i.stream_settings
                .as_ref()
                .and_then(|ss| ss.network.as_deref())
                == Some("xdrive")
            {
                let dec = st.decryption.as_deref().unwrap_or("");
                if dec.is_empty() || dec == "none" {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: the xdrive transport needs VLESS \"decryption\", run \"xray vlessenc\" to get one"
                    ));
                }
            }
        }
        // trojan 入站：官方 `TrojanServerConfig.Build` 先打弃用提示，再逐 client 拒 `flow`
        // （`Flow for Trojan` 已移除），错误链只到 handler 层。
        // 官方 VMess 入站在 Build 期同样逐用户解析 id（`uuid.ParseString`），
        // 错误链比 vless 少一层 flow/encryption 校验。
        if i.protocol_is("vmess") {
            let tag = i.tag.clone().unwrap_or_default();
            let st = i.settings.clone().unwrap_or_default();
            for u in st.users.iter().chain(st.clients.iter()) {
                check_uuid_official(&u.id).map_err(|e| {
                    format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol vmess > {e}"
                    )
                })?;
            }
        }
        if i.protocol_is("trojan") {
            let tag = i.tag.clone().unwrap_or_default();
            let st = i.settings.clone().unwrap_or_default();
            let flow_bad = st
                .clients
                .iter()
                .chain(st.users.iter())
                .any(|u| !u.flow.is_empty());
            if flow_bad {
                warn_protocol("trojan");
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol trojan > \
common/errors: The feature Flow for Trojan has been removed. Please update your config(s) according to release note and documentation."
                ));
            }
        }
        // shadowsocks 入站：官方 `inboundConfigurationWithPassword` 先校验口令非空，再校验
        // `method`（`unknown cipher method: <method>`）。
        if i.protocol_is("shadowsocks") {
            let tag = i.tag.clone().unwrap_or_default();
            let st = i.settings.clone().unwrap_or_default();
            let handler_err = |e: &str| {
                // 官方 `ShadowsocksServerConfig.Build` 开头就 `PrintNonRemovalDeprecated...`；
                // 走 handler 错误退出时这条告警几乎总能刷出（成功退出常常被进程直接丢掉）。
                crate::warn_protocol("shadowsocks");
                format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol shadowsocks > infra/conf: {e}"
                )
            };
            // 多用户形态（SS2022）：rxray 只认 `clients[].password` 作为 PSK，逐个校验非空；
            // 单密码形态再校验 `method`。
            let user_form = !st.clients.is_empty() || !st.users.is_empty();
            // 缺 `password` 的用户解成空口令（官方 `ShadowsocksUserConfig.Password` 零值），
            // 多用户形态下同样要落 `bad key` / `password is not specified`，不能过滤掉。
            let user_passes: Vec<String> = if !st.clients.is_empty() {
                st.clients
                    .iter()
                    .map(|u| u.password.clone().unwrap_or_default())
                    .collect()
            } else {
                st.users
                    .iter()
                    .map(|u| u.password.clone().unwrap_or_default())
                    .collect()
            };
            // SS2022 的空口令在官方是「PSK 长度不对」，报在建 server 期，早于 handler 期
            // 的 `password is not specified`。
            let is_2022 =
                crate::ss2022::Method::parse(&st.method.clone().unwrap_or_default()).is_some();
            // 官方 `buildShadowsocks2022` 里 `config.Key = v.Password` 取的是**顶层**口令，
            // 多用户形态（`clients`/`users`）也不会拿 `clients[i].password` 顶替；顶层口令
            // 缺失或长度不符时 `ParseKey`/`MultiUserInbound` 一律落 `bad key`。
            let pass_list: Vec<String> = if is_2022 {
                let mut v = vec![st.password.clone().unwrap_or_default()];
                v.extend(user_passes.iter().cloned());
                v
            } else if !user_passes.is_empty() {
                user_passes.clone()
            } else {
                vec![st.password.clone().unwrap_or_default()]
            };
            // 官方非 2022 多用户分支（`processUser`）与 2022 多用户分支都逐个用户校验：
            // 口令非空在前（非 2022 落 `password is not specified`），`method` 规则在后
            // （非 2022 要合法 cipher，2022 必须为空）。
            if !user_passes.is_empty() {
                let users: Vec<&crate::conf::config::User> = if !st.clients.is_empty() {
                    st.clients.iter().collect()
                } else {
                    st.users.iter().collect()
                };
                for u in users {
                    let cipher = u.cipher.clone().unwrap_or_default();
                    if is_2022 {
                        if !cipher.is_empty() {
                            return Err(handler_err(
                                "shadowsocks 2022 (multi-user): users must have empty method",
                            ));
                        }
                    } else if crate::shadowsocks::Method::parse(&cipher).is_none() {
                        return Err(handler_err(&format!("unsupported cipher method: {cipher}")));
                    }
                }
            }
            for pass in &pass_list {
                if pass.is_empty() {
                    if is_2022 {
                        crate::warn_protocol("shadowsocks");
                        return Err(
                            "CREATE_RAW:main: failed to create server > proxy/shadowsocks_2022: bad key"
                                .to_string(),
                        );
                    }
                    return Err(handler_err("Shadowsocks password is not specified."));
                }
            }
            if !user_form {
                let method = st.method.clone().unwrap_or_default();
                if crate::ss2022::Method::parse(&method).is_none()
                    && crate::shadowsocks::Method::parse(&method).is_none()
                {
                    return Err(handler_err(&format!("unknown cipher method: {method}")));
                }
            }
            // SS2022 的 PSK 是 base64 后的 16/32 字节；长度不符时官方在建 server 期报 `bad key`。
            if let Some(m) = crate::ss2022::Method::parse(&st.method.clone().unwrap_or_default()) {
                let bad = pass_list.iter().any(|pass| {
                    pass.split(':').any(|part| {
                        crate::ss2022::decode_psk(part)
                            .map(|b| b.len())
                            .unwrap_or(0)
                            != m.key_len()
                    })
                });
                if bad {
                    // 官方在建 server 之前已经由 `Build` 打过弃用提示，这里补上同一行。
                    crate::warn_protocol("shadowsocks");
                    return Err(
                        "CREATE_RAW:main: failed to create server > proxy/shadowsocks_2022: bad key"
                            .to_string(),
                    );
                }
            }
        }
        // wireguard 入站：官方 `WireGuardConfig.Build` 无条件跑 `ParseWireGuardKey(c.SecretKey)`，
        // `settings` 缺省/null 时私钥是空串，同样落 `key must not be empty`（文案带 `%w` 残留）。
        if i.protocol_is("wireguard") {
            let tag = i.tag.clone().unwrap_or_default();
            let fail = |e: &str| {
                format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol wireguard > infra/conf: {e}"
                )
            };
            let st = i.settings.clone().unwrap_or_default();
            let secret = st.secret_key.as_deref().unwrap_or_default();
            if let Some(e) = parse_wireguard_key_error(secret) {
                return Err(fail(&format!(
                    "invalid WireGuard secret key: %winfra/conf: {e}"
                )));
            }
            for peer in st.peers.clone().unwrap_or_default() {
                // 官方只有非空 key 才会解析（`if c.PublicKey != "" { … }`）。
                for key in [
                    peer.public_key.clone(),
                    peer.pre_shared_key.clone().unwrap_or_default(),
                ]
                .into_iter()
                .filter(|k| !k.is_empty())
                {
                    if let Some(e) = parse_wireguard_key_error(&key) {
                        return Err(fail(&e));
                    }
                }
            }
        }
        // `protocol: hysteria`（官方 `proxy/hysteria`）：Build 期先校验 version，再校验
        // `hysteriaSettings`；错误链与官方 `-test` 逐字一致。
        if i.protocol_is("hysteria") {
            let tag = i.tag.clone().unwrap_or_default();
            let ver = i.settings.as_ref().and_then(|s| s.version).unwrap_or(0);
            if ver != 2 {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol hysteria > infra/conf: version != 2"
                ));
            }
            let idle = i
                .stream_settings
                .as_ref()
                .and_then(|s| s.hysteria_settings.as_ref())
                .and_then(|h| h.udp_idle_timeout)
                .unwrap_or(0);
            if let Some(v) = i
                .stream_settings
                .as_ref()
                .and_then(|s| s.hysteria_settings.as_ref())
                .and_then(|h| h.version)
            {
                if v != 2 {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build stream settings for inbound detour > \
infra/conf: Failed to build Hysteria config. > infra/conf: version != 2"
                    ));
                }
            }
            if !i
                .stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .map(|n| n.eq_ignore_ascii_case("hysteria"))
                .unwrap_or(false)
            {
                // 官方这条在 `core.New` 建 server 时报，错误链单起一支。
                pending_create.get_or_insert_with(|| {
                    "CREATE_RAW:main: failed to create server > proxy/hysteria: not hysteria transport"
                        .to_string()
                });
            }
            if idle != 0 && !(2..=600).contains(&idle) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: Failed to build Hysteria config. > infra/conf: UdpIdleTimeout must be between 2 and 600"
                ));
            }
        }
        // 官方 `proxy/dokodemo.(*DokodemoDoor).Init` 在建 server 期要求 allowedNetworks 非空，
        // 只有显式写 `network: []` 才会空（缺省 / `""` / `[""]` 都落默认 TCP，实测过）。
        if i.protocol_is("dokodemo-door")
            && i.settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .is_some_and(|n| n == config::NETWORK_EMPTY_ARRAY)
        {
            pending_create.get_or_insert_with(|| {
                "CREATE_RAW:main: failed to create server > proxy/dokodemo: no network specified"
                    .to_string()
            });
        }
        // 官方 `proxy/wireguard.NewServer` 建 server 期的校验顺序：先 `address`（`ParseAddr`
        // 失败再试 `ParsePrefix`），再每个 peer 的 `publicKey`（hex 解码后必须 32 字节，错误带
        // `proxy/wireguard:` 包前缀），最后 `allowedIPs`（`netip.ParsePrefix` 原生错误，不带前缀）。
        if i.protocol_is("wireguard") && pending_create.is_none() {
            let st = i.settings.clone().unwrap_or_default();
            let addrs = st.address.as_ref().map(|a| a.list()).unwrap_or_default();
            let mut first: Option<String> = None;
            for a in &addrs {
                if crate::net::xicmp::netip::parse_addr(a).is_ok() {
                    continue;
                }
                if let Err(e) = crate::transport::masque::parse_server_addr(a) {
                    first = Some(e);
                    break;
                }
            }
            if first.is_none() {
                'peers: for p in st.peers.clone().unwrap_or_default() {
                    // Build 期已把 key 规范成 hex（或空串），这里只看解码后的字节数。
                    if wg_key_bytes(&p.public_key) != Some(32) {
                        first = Some("proxy/wireguard: len(slice) != 32".to_string());
                        break;
                    }
                    for ip in p.allowed_ips.clone().unwrap_or_default() {
                        if let Err(e) = crate::transport::masque::parse_server_addr(&ip) {
                            first = Some(e);
                            break 'peers;
                        }
                    }
                }
            }
            if let Some(e) = first {
                pending_create = Some(format!("CREATE_RAW:main: failed to create server > {e}"));
            }
        }
        // `tun` 的 MTU 不做区间校验：官方 `TunConfig.Build` 原样透传（实测 0/40/65536
        // 都过 `-test`），越界在起核建 TUN 设备时才由系统报错。
        if i.protocol_is("tun") {
            // 官方 `TunConfig.Build` 的默认值/平台约束/WFP 展开都在入站构建期执行。
            let settings = i.settings.clone().unwrap_or_default();
            if let Err(e) = config::TunInbound::from_settings(&settings) {
                let tag = i.tag.clone().unwrap_or_default();
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol tun > {e}"
                ));
            }
        }
        // 官方 `MasqueConfig.Build` 在入站侧同样校验 `warp`（私钥/公钥/address），
        // 错误链只有 inbound config 一层，没有 handler 那层包装。校验发生在
        // `buildStreamSettings` 期间，早于「masque 传输只能用于 masque 入站」的判定，
        // 所以这里不限定 handler 协议，只要 stream 是 masque 就先跑。
        if let Some(ss) = i.stream_settings.as_ref() {
            if let Err(e) = check_masque_warp(ss) {
                let itag = i.tag.clone().unwrap_or_default();
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {itag} > {e}"
                ));
            }
        }
        // masque 入站：官方在 Build 期就校验 users / address 前缀 / mtu。
        if i.protocol_is("masque") {
            let settings = i.settings.clone().unwrap_or_default();
            masque::MasqueServerSettings::from_in(&settings, i.stream_settings.as_ref()).map_err(
                |e| {
                    // 「传输不是 masque」「缺 security: tls」是创建期（`NewServer`）的检查，
                    // 带 `CREATE:` 前缀直接上抛，由 wrap_validate_err 切成创建期错误链。
                    if e.starts_with("CREATE:") {
                        return e;
                    }
                    // 官方 Build 期的三层包装：inbound config → inbound handler → MASQUE。
                    let tag = i.tag.clone().unwrap_or_default();
                    format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol masque > infra/conf: {e}"
                    )
                },
            )?;
        }
        // 官方 `infra/conf/xray.go:212-215`：handler 建完后，若 stream 是 masque 传输
        // 而 handler 不是 `*masque.ServerConfig`，直接报（load 期）。
        if !i.protocol_is("masque")
            && i.stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .map(|n| n.eq_ignore_ascii_case("masque"))
                .unwrap_or(false)
        {
            let itag = i.tag.clone().unwrap_or_default();
            return Err(format!(
                "infra/conf: failed to build inbound config with tag {itag} > \
infra/conf: the masque transport can only be used by the masque inbound"
            ));
        }
        // 官方 `validateXDrive`：xdrive 传输的入站只能监听一个端口（`"port": 0` 展开成
        // 0 个端口也算错，`"port": "0"` 则是 1 个）。没写 `port` 时官方 `pl` 是 nil，跳过。
        if i.stream_settings
            .as_ref()
            .and_then(|s| s.network.as_deref())
            .map(|n| n.eq_ignore_ascii_case("xdrive"))
            .unwrap_or(false)
        {
            if let Some(Some(n)) = cfg.inbound_port_counts.get(in_idx) {
                if *n != 1 {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {} > \
infra/conf: the xdrive transport can only listen on one port",
                        i.tag.clone().unwrap_or_default()
                    ));
                }
            }
        }
        // 官方判重发生在 create 期（`app/proxyman/inbound: existing tag found`），且只看
        // 显式 `tag`：两个都省略 tag 的同协议入站是合法的（默认 tag 不进判重表）。
        // 所以这里只先记下来，等 Build 全部走完、函数返回前再报。
        if let Some(tag) = i.tag.clone() {
            if tags.contains(&tag) && dup_inbound.is_none() {
                dup_inbound = Some(tag.clone());
            }
            tags.push(tag);
        }
        // 官方 warning 走异步 buffered logger，`-test` 失败会 `os.Exit(23)` 丢掉未 flush 的
        // 尾部日志；所以 warning 必须等该实体全部校验通过后才入队。
        warn_protocol(&i.protocol);
    }
    let known_out = [
        "freedom",
        "blackhole",
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "socks",
        "http",
        "loopback",
        "dns",
        "wireguard",
        "hysteria",
        "masque",
    ];
    let mut otags: Vec<String> = Vec::new();
    let mut dup_outbound: Option<String> = None;
    for o in &cfg.outbounds {
        // 官方 `OutboundDetourConfig.Build` 顺序：proxySettings → targetStrategy → sendThrough →
        // streamSettings → mux → protocol。
        validate_out_detour(o)?;

        // 官方 `transport_sockopt.go` 先校验 `domainStrategy`（大小写不敏感，空值放行），
        // 再校验 `addressPortStrategy`；两者都错时先报 domain（实测）。
        if let Some(ss) = o.stream_settings.as_ref() {
            check_sockopt_domain_out(&o.tag.clone().unwrap_or_default(), ss)?;
        }
        // 官方 `infra/conf/transport_sockopt.go`：`addressPortStrategy` 只认这七个值
        // （大小写不敏感），其余报 `unsupported address and port strategy: <原值>`；
        // 另外 `infra/conf/xray.go` 额外禁止 freedom 出站使用它。
        if let Some(v) = o
            .stream_settings
            .as_ref()
            .and_then(|s| s.sockopt.as_ref())
            .and_then(|s| s.address_port_strategy.as_deref())
        {
            let lower = v.to_ascii_lowercase();
            let known = [
                "",
                "none",
                "srvportonly",
                "srvaddressonly",
                "srvportandaddress",
                "txtportonly",
                "txtaddressonly",
                "txtportandaddress",
            ];
            let tag = o.tag.clone().unwrap_or_default();
            if !known.contains(&lower.as_str()) {
                return Err(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build sockopt. > \
infra/conf: unsupported address and port strategy: {v}"
                ));
            }
            if o.protocol_is("freedom") && lower != "none" && !lower.is_empty() {
                return Err(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: freedom outbound does not support \"sockopt.addressPortStrategy\""
                ));
            }
        }
        // 官方 `OutboundDetourConfig.Build` 顺序：sendThrough → streamSettings → mux → protocol。
        if let Some(ss) = o.stream_settings.as_ref() {
            let who = format!(
                "outbound {}",
                o.tag.clone().unwrap_or_else(|| o.protocol.clone())
            );
            let mask_prefix = format!(
                "infra/conf: failed to build outbound config with tag {} > \
infra/conf: failed to build stream settings for outbound detour",
                o.tag.clone().unwrap_or_default()
            );
            check_stream(&who, &mask_prefix, ss)?;
        }
        // 官方 `infra/conf/xray.go:405-408`：handler 建完后，若 stream 是 masque 传输
        // 而 handler 不是 `*masque.ClientConfig`，直接报（load 期，早于 create server）。
        if !o.protocol_is("masque")
            && o.stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .map(|n| n.eq_ignore_ascii_case("masque"))
                .unwrap_or(false)
        {
            let otag = o.tag.clone().unwrap_or_default();
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {otag} > \
infra/conf: the masque transport can only be used by the masque outbound"
            ));
        }
        // 官方 `HysteriaClientConfig.Build` 只认 version=2，且 address/port 必填。
        if o.protocol_is("hysteria") {
            let st = o.settings.clone().unwrap_or_default();
            let tag = o.tag.clone().unwrap_or_default();
            let wrap = |e: String| {
                format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol hysteria > infra/conf: {e}"
                )
            };
            // `hysteriaSettings.version` 属于 stream 层，官方走 `build stream settings` 链。
            if let Some(v) = o
                .stream_settings
                .as_ref()
                .and_then(|s| s.hysteria_settings.as_ref())
                .and_then(|h| h.version)
            {
                if v != 2 {
                    return Err(format!(
                        "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build Hysteria config. > infra/conf: version != 2"
                    ));
                }
            }
            let cfg = hysteria::HysteriaSettings::from_out(&st, o.stream_settings.as_ref())
                .map_err(wrap)?;
            hysteria::HysteriaOutbound::new(cfg).map_err(wrap)?;
        }
        // 官方 `proxy/hysteria.NewClient`（`client.go:35-37`）与 `proxy/masque.NewClient`
        // （`client.go:60-64`）在建 server 期先看 stream settings 里的 `ProtocolSettings`
        // 是不是同协议传输：不是就报 `not <协议> transport`。也就是说这两个出站**必须**
        // 配 `streamSettings.network` 且与该协议同名，缺省或不匹配都算错。
        if o.protocol_is_any(&["hysteria", "masque"]) {
            let want = o.protocol_lower();
            let want = want.as_str();
            let net = o
                .stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .map(|n| n.to_ascii_lowercase());
            if net.as_deref() != Some(want) {
                pending_create.get_or_insert_with(|| {
                    format!(
                        "CREATE_RAW:main: failed to create server > proxy/{want}: not {want} transport"
                    )
                });
            }
        }
        // 官方 masque：address/port 必填（handler 层），传输/path/headers/warp（stream 层）。
        if o.protocol_is("masque") {
            let st = o.settings.clone().unwrap_or_default();
            let tag = o.tag.clone().unwrap_or_default();
            // 官方 26.11.9 已删除 `allowInsecure`，TLS 构建期直接拒绝。
            if o.stream_settings
                .as_ref()
                .and_then(|ss| ss.tls_settings.as_ref())
                .and_then(|ts| ts.allow_insecure)
                .unwrap_or(false)
            {
                return Err(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build TLS config. > \
common/errors: The feature \"allowInsecure\" has been removed and migrated to \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn). Please update your config(s) according to release note and documentation."
                ));
            }
            if let Some(mss) = o.stream_settings.as_ref() {
                if let Err(e) = check_masque_warp(mss) {
                    return Err(format!(
                        "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
                    ));
                }
            }
            // 官方 stream build 只在 network 就是 `masque` 时才构建 masqueSettings：
            // network 写成别的传输时这里不报 `transport must be "masque"`，
            // 而是留到 core 建 server 期报 `not masque transport`（见上方 pending_create）。
            let net_mismatch = o
                .stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .map(|n| !n.eq_ignore_ascii_case("masque"))
                .unwrap_or(false);
            let stream_for_masque = if net_mismatch {
                None
            } else {
                o.stream_settings.as_ref()
            };
            let cfg =
                masque::MasqueClientSettings::from_out(&st, stream_for_masque).map_err(|e| {
                    if e.starts_with("CREATE:") {
                        return e;
                    }
                    // 两个阶段两种链：settings（address/port/remoteDNS）走 handler，其余走 stream。
                    let handler = e.starts_with("MASQUE: \"address\"")
                        || e.starts_with("MASQUE: \"port\"")
                        || e.starts_with("MASQUE: invalid \"remoteDNS\"");
                    if handler {
                        format!(
                            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol masque > infra/conf: {e}"
                        )
                    } else {
                        format!(
                            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build MASQUE config. > infra/conf: {e}"
                        )
                    }
                })?;
            if cfg.path.is_empty() {
                return Err("masque outbound: empty path".to_string());
            }
        }
        // 官方 `FreedomClientConfig.Build`：只要写了 `finalRules` 就先整体提示迁移到
        // `firewall`，逐条 Build 时再对 `blockDelay` 单独提示迁移到 `firewall.delay`。
        if o.protocol_is("freedom") {
            let has_final_rules = o
                .settings
                .as_ref()
                .and_then(|s| s.final_rules.as_ref())
                .is_some();
            if has_final_rules {
                // 官方同样走异步 logger：freedom 自己报错时这一行会丢，成功路径稳定可见。
                crate::app::log::warn_create_phase(
                    "common/errors: This feature finalRules is deprecated, will be removed soon \
and being migrated to firewall. Please update your config(s) according to release note and \
documentation before removal."
                        .to_string(),
                );
            }
            let has_block_delay = o
                .settings
                .as_ref()
                .and_then(|s| s.firewall.as_ref().or(s.final_rules.as_ref()))
                .map(|rules| rules.iter().any(|r| r.block_delay.is_some()))
                .unwrap_or(false);
            if has_block_delay {
                crate::app::log::warn_create_phase(
                    "common/errors: This feature firewall.blockDelay is deprecated, will be removed soon \
and being migrated to firewall.delay. Please update your config(s) according to release note and \
documentation before removal."
                        .to_string(),
                );
            }
        }
        if let Some(tag) = o.tag.clone() {
            if otags.contains(&tag) && dup_outbound.is_none() {
                dup_outbound = Some(tag.clone());
            }
            otags.push(tag);
        }
        // 官方 `OutboundDetourConfig.Build` 顺序是 streamSettings（含 transport / headers.host
        // 的弃用提示）→ mux → 协议 handler，所以传输层 Warning 必须早于协议 Warning 入队。
        warn_transport(o.stream_settings.as_ref());
        // 官方按 detour 解析找配置 id：未注册的出站协议一律 `unknown config id`，且这一步
        // 早于 handler 层的 transport 限制（`protocol: xdrive` 因此不报
        // `the xdrive transport can only be used by VLESS`）。
        if !known_out.contains(&o.protocol_lower().as_str()) {
            let tag = o.tag.clone().unwrap_or_default();
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol {0} > infra/conf: unknown config id: {1}",
                o.protocol,
                o.protocol_lower()
            ));
        }
        validate_out_protocol(o)?;
        // trojan / shadowsocks 出站的弃用告警已在 handler 分支开头打（要早于 handler 自己的
        // 报错），这里跳过避免重复（实测 ss 出站成功时原本会打两遍）。
        if !o.protocol_is_any(&["trojan", "shadowsocks", "blackhole"]) {
            warn_protocol(&o.protocol);
        }
        warn_freedom_strategy(o);
    }
    // 官方 `proxy/wireguard.NewClient` 在建 server 期检查 peers 非空（config 全部构建完才轮到
    // create server，所以这条错误链不带 `failed to load config files`）。
    for o in &cfg.outbounds {
        // 官方 `proxy/shadowsocks_2022.NewClient` 在建 server 期解析 PSK：先按 base64 解，
        // 解不开就按原串，长度必须等于 keySaltLength，否则 `invalid key` 套 `bad key`。
        if o.protocol_is("shadowsocks") {
            let st = o.settings.clone().unwrap_or_default();
            for srv in out_servers(&st) {
                let method = srv.method.clone().unwrap_or_default();
                let Some(m) = crate::ss2022::Method::parse(&method) else {
                    continue;
                };
                let pwd = srv.password.clone().unwrap_or_default();
                let bad = pwd.split(':').any(|part| {
                    crate::ss2022::decode_psk(part)
                        .map(|b| b.len())
                        .unwrap_or(0)
                        != m.key_len()
                });
                if bad {
                    return Err(format!(
                        "CREATE_RAW:main: failed to create server > proxy/shadowsocks_2022: \
invalid key: {pwd} > proxy/shadowsocks_2022: bad key"
                    ));
                }
            }
        }
        if o.protocol_is("wireguard") {
            let st = o.settings.clone().unwrap_or_default();
            let peers = st.peers.clone().unwrap_or_default();
            if peers.is_empty() {
                return Err(
                    "CREATE_RAW:main: failed to create server > proxy/wireguard: empty peers"
                        .to_string(),
                );
            }
            // 客户端只能主动向有 endpoint 的 peer 握手，官方 `NewClient` 在建 server 期就拦；
            // `publicKey` 的检查在 `endpoint` 之前（client.go 74-80）。
            for p in &peers {
                if p.public_key.is_empty() {
                    return Err(
                        "CREATE_RAW:main: failed to create server > proxy/wireguard: \
peer without publickey"
                            .to_string(),
                    );
                }
                if p.endpoint.as_deref().map(str::is_empty).unwrap_or(true) {
                    return Err(
                        "CREATE_RAW:main: failed to create server > proxy/wireguard: \
peer without endpoint"
                            .to_string(),
                    );
                }
            }
            // 官方 `wireguard.NewClient`（client.go:85-98）：本端地址先按 `netip.ParseAddr`
            // 解析，失败再按 `netip.ParsePrefix`，两者都失败就抛出 prefix 的错误（不带任何
            // 包名前缀）。错误链首层是 create server。
            for a in st.address.as_ref().map(|v| v.all()).unwrap_or_default() {
                if crate::net::xicmp::netip::parse_addr(&a).is_ok() {
                    continue;
                }
                if let Err(e) = crate::transport::masque::parse_server_addr(&a) {
                    return Err(format!("CREATE_RAW:main: failed to create server > {e}"));
                }
            }
        }
    }
    if let Some(routing) = cfg.routing.as_ref() {
        // 官方 `infra/conf/routing.go`：规则必须至少有一个目标，否则加载期就报。
        for rule in &routing.rules {
            let has_target = rule
                .outbound_tag
                .as_deref()
                .map(|t| !t.is_empty())
                .unwrap_or(false)
                || rule
                    .balancer_tag
                    .as_deref()
                    .map(|t| !t.is_empty())
                    .unwrap_or(false);
            if !has_target {
                return Err("infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > \
infra/conf: neither outboundTag nor balancerTag is specified in routing rule"
                    .to_string());
            }
        }
        // 官方 `infra/conf`：balancer 的 selector 不能为空（在规则校验之后）。
        for b in &routing.balancers {
            if b.selector.is_empty() {
                return Err("infra/conf: failed to build routing configuration > \
infra/conf: empty selector list"
                    .to_string());
            }
        }
        // 官方 `infra/conf`：balancer 的 `strategy` 走 `strategyConfigLoader`，
        // 未识别的 type 报 `unknown balancing strategy`；`leastLoad` 的 settings
        // 按 `strategyLeastLoadConfig` 解码，错误再加一层 `failed to parse to strategy config.`。
        for b in &routing.balancers {
            if let Some(st) = b.strategy.as_ref() {
                validate_balancer_strategy(st)?;
            }
        }
        // 官方 `app/router` 的 `BalancingRule.Build`：策略走 `strings.ToLower` 后
        // leastping / leastload，或（fallbackTag 非空且策略为 ""/random/roundrobin）
        // 都要求 observatory，缺失时报 `balancing strategy <lc> requires an observatory`。
        let no_obs = cfg.observatory.is_none() && cfg.burst_observatory.is_none();
        if no_obs {
            for b in &routing.balancers {
                let lc = b
                    .strategy
                    .as_ref()
                    .and_then(|s| s.kind.clone())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let has_fb = b
                    .fallback_tag
                    .as_deref()
                    .map(|t| !t.is_empty())
                    .unwrap_or(false);
                let needs = matches!(lc.as_str(), "leastping" | "leastload")
                    || (has_fb && matches!(lc.as_str(), "" | "random" | "roundrobin"));
                if needs {
                    return Err(format!(
                        "CREATE_ANY:app/router: balancing strategy {lc} requires an observatory"
                    ));
                }
            }
        }
        // 官方 `app/router` 不在加载期校验 `rule.outboundTag` 是否存在（`-test` 放行），
        // 缺 tag 只在运行期 `routedDispatch` 里 `non existing outTag` 并关掉这条 link，
        // 因为 tag 可能是「稍后才出现的」反向代理出站。
    }
    // 官方 `app/version.New`（批次 354）：建 server 期按 `min`/`max` 比较核心版本。
    if let Some(v) = cfg.version.as_ref().and_then(|v| v.as_object()) {
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let (min, max) = (s("min"), s("max"));
        let core = CORE_VERSION;
        if !min.is_empty() {
            match compare_versions(&min, core) {
                Ok(r) if r > 0 => {
                    return Err(format!(
                        "CREATE_RAW:main: failed to create server > app/version: this config must be run on version {min} or higher"
                    ))
                }
                Ok(_) => {}
                Err(e) => return Err(format!("CREATE_RAW:main: failed to create server > app/version: {e}")),
            }
        }
        if !max.is_empty() {
            match compare_versions(&max, core) {
                Ok(r) if r < 0 => {
                    return Err(format!(
                        "CREATE_RAW:main: failed to create server > app/version: this config should be run on version {max} or lower"
                    ))
                }
                Ok(_) => {}
                Err(e) => return Err(format!("CREATE_RAW:main: failed to create server > app/version: {e}")),
            }
        }
    }
    // 官方 `app/proxyman/inbound/always.go`：PortList 展开后命中 0 且协议支持 TCP 时
    // 报 `port 0 is not allowed for listening on TCP`（数字 0 解出空 PortList，不报错）。
    for (in_idx, i) in cfg.inbounds.iter().enumerate() {
        // 数字形态 `"port": 0` 解出的是空 PortList（`inbound_port_counts` 记 0），官方
        // 既不建 worker 也不报错；只有字符串形态（`"null"`/`"0"`/`"0-0"`）落成
        // `Range{0,0}` 时才报 `port 0 is not allowed for listening on TCP`。
        let expands_to_zero = cfg.inbound_port_counts.get(in_idx).and_then(|c| *c) == Some(1);
        if i.port == Some(0)
            && expands_to_zero
            && !matches!(i.protocol.to_ascii_lowercase().as_str(), "wireguard")
        {
            return Err(
                "CREATE_ANY:app/proxyman/inbound: port 0 is not allowed for listening on TCP"
                    .to_string(),
            );
        }
    }
    // create 期（Build 全部通过之后）才报重复 handler tag：官方先建入站再建出站，
    // 所以两者的冲突顺序也是「入站优先」。
    if let Some(e) = pending_create {
        return Err(e);
    }
    if let Some(tag) = dup_inbound {
        return Err(format!(
            "CREATE_ANY:app/proxyman/inbound: existing tag found: {tag}"
        ));
    }
    if let Some(tag) = dup_outbound {
        return Err(format!(
            "CREATE_ANY:multierr: app/proxyman/outbound: existing tag found: {tag} | "
        ));
    }
    Ok(())
}

/// `qType`：数字、`"28"`、`"1-2"` 或数组（官方 `PortList`）。
pub(crate) fn expand_dns_qtypes(v: &serde_json::Value) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    let mut one = |item: &serde_json::Value| -> Result<(), String> {
        match item {
            serde_json::Value::Number(n) => out.push((n.as_u64().unwrap_or(0) & 0xffff) as u16),
            serde_json::Value::String(s) => {
                let Some((from, to)) = crate::config::parse_range_string(s) else {
                    return Err(format!("dns outbound: invalid qType {s}"));
                };
                for t in from..=to.max(from) {
                    out.push((t & 0xffff) as u16);
                }
            }
            _ => {}
        }
        Ok(())
    };
    match v {
        serde_json::Value::Array(list) => {
            for it in list {
                one(it)?;
            }
        }
        other => one(other)?,
    }
    Ok(out)
}

pub(crate) fn vless_encryption_startup_check(cfg: &Config) -> Option<String> {
    // VLESS Encryption 数据面已接通：xorMode 0=native / 1=xorpub / 2=random 均在
    // `crate::proto::vless_enc` 实现（`XorConn` 读写 XOR 包装、`ServerInstance`/
    // `ClientInstance` 握手；单测 `xorpub_mode_still_handshakes`、
    // `random_mode_1rtt_roundtrips` 覆盖 mode 1/2 往返），服务端入站由
    // `app/runserver.rs` 的 `ServerInstance::init` 接线、客户端出站由
    // `app/outbound.rs` 的 `ClientInstance::init` 接线。本函数是 `app/run.rs`
    // 启动期调用的**对账钩子**（原名 `vless_encryption_unimplemented` 容易误读成
    // 「加密功能未实现」，故改名）：它只遍历入站 `decryption` / 出站 `encryption`
    // 并调 `parse_mlkem` 做可解析性对账，**恒返回 `None`、从不拒绝任何组合**——
    // 官方同样不在启动期因 encryption 取值拒绝配置，校验落在各自的 Build 段。
    // 函数体仅保留
    // 入站 `decryption` 与出站 `encryption` 的遍历及 `parse_mlkem` 解析占位；
    // xorMode=random 不再被拒绝，encryption 与 flow=xtls-rprx-vision 也可同用
    // （vision 组合的说明见本函数下方注释）。真正的配置校验在入站 Build 段
    // （本文件 vless 入站分支）与出站 `validate_out_protocol` 段完成。
    for i in &cfg.inbounds {
        if !i.protocol_is("vless") {
            continue;
        }
        let dec = i
            .settings
            .as_ref()
            .and_then(|s| s.decryption.clone())
            .unwrap_or_default();
        let _ = dec;
    }
    for o in &cfg.outbounds {
        if !o.protocol_is("vless") {
            continue;
        }
        let users = o
            .settings
            .as_ref()
            .and_then(|s| s.vnext.as_ref())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        for v in users {
            for u in &v.users {
                let enc = u.encryption.clone().unwrap_or_default();
                if enc == "none" || enc.is_empty() {
                    continue;
                }
                // encryption 与 flow=xtls-rprx-vision 可以同用：官方在加密连接上把
                // `CanSpliceCopy` 设为 3（禁用 splice），padding 仍作用在明文记录层之上。
                let _ = crate::confpb::parse_mlkem(&enc, false);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::config::{Fallback, IntRange, RealitySettings};
    use serde_json::json;

    fn fb(dest: &str, xver: u64, path: Option<&str>) -> Fallback {
        Fallback {
            dest: dest.to_string(),
            xver,
            path: path.map(|p| p.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn fallback_dest_kind_inference() {
        assert_eq!(fallback_dest_kind(""), None);
        assert_eq!(
            fallback_dest_kind("serve-ws-none"),
            Some(FallbackDestKind::Serve)
        );
        assert_eq!(
            fallback_dest_kind("/var/run/x.sock"),
            Some(FallbackDestKind::Unix)
        );
        assert_eq!(
            fallback_dest_kind("@abstract"),
            Some(FallbackDestKind::Unix)
        );
        assert_eq!(fallback_dest_kind("@@padded"), Some(FallbackDestKind::Unix));
        // 纯数字按端口处理。
        assert_eq!(fallback_dest_kind("443"), Some(FallbackDestKind::Tcp));
        assert_eq!(fallback_dest_kind("0"), Some(FallbackDestKind::Tcp));
        assert_eq!(
            fallback_dest_kind("1.2.3.4:80"),
            Some(FallbackDestKind::Tcp)
        );
        assert_eq!(fallback_dest_kind("[::1]:80"), Some(FallbackDestKind::Tcp));
        assert_eq!(
            fallback_dest_kind("example.com:443"),
            Some(FallbackDestKind::Tcp)
        );
        assert_eq!(
            fallback_dest_kind("70000"),
            None,
            "超出 u16 的纯数字不是端口"
        );
        assert_eq!(fallback_dest_kind(":80"), None, "空主机名不可拨号");
        assert_eq!(fallback_dest_kind("example.com"), None, "缺端口");
        assert_eq!(fallback_dest_kind("::1:80"), None, "IPv6 必须带方括号");
    }

    #[test]
    fn validate_fallbacks_check_order() {
        assert!(validate_fallbacks(&[]).is_ok());
        assert!(validate_fallbacks(&[
            fb("443", 2, Some("/ws")),
            fb("@sock", 0, None),
            fb("1.2.3.4:80", 1, Some("")),
        ])
        .is_ok());

        let err = validate_fallbacks(&[fb("443", 0, Some("ws"))]).unwrap_err();
        assert!(
            err.contains("\"path\" must be empty or start with \"/\""),
            "{err}"
        );

        let err = validate_fallbacks(&[fb("not-a-dest", 0, None)]).unwrap_err();
        assert!(
            err.contains("please fill in a valid value for every \"dest\""),
            "{err}"
        );

        let err = validate_fallbacks(&[fb("443", 3, None)]).unwrap_err();
        assert!(err.contains("\"xver\" only accepts 0, 1, 2"), "{err}");

        // 官方循环体顺序是 path -> dest -> xver：三处都错时先报 path。
        let err = validate_fallbacks(&[fb("bad", 9, Some("bad"))]).unwrap_err();
        assert!(err.contains("\"path\""), "{err}");
    }

    #[test]
    fn reality_dest_text_follows_target_inference() {
        assert_eq!(reality_dest_text(&json!(null)), "0");
        assert_eq!(reality_dest_text(&json!(443)), "443");
        assert_eq!(reality_dest_text(&json!(0)), "0");
        assert_eq!(
            reality_dest_text(&json!(70000)),
            "",
            "超 u16 数字解不出 target"
        );
        assert_eq!(
            reality_dest_text(&json!("example.com:443")),
            "example.com:443"
        );
        assert_eq!(reality_dest_text(&json!(true)), "");
    }

    #[test]
    fn reality_settings_json_round_trips_fields() {
        let empty = reality_settings_json(&RealitySettings::default());
        assert_eq!(empty, json!({}), "默认值不产生任何字段");

        let rs = RealitySettings {
            server_name: Some("example.com".into()),
            public_key: Some("pk".into()),
            dest: Some(json!("dest.example:443")),
            target: Some(json!("target.example:443")),
            server_names: vec!["a.example".into()],
            short_ids: vec!["ab".into()],
            max_time_diff: 5000,
            xver: Some(json!(1)),
            ..Default::default()
        };
        let v = reality_settings_json(&rs);
        assert_eq!(v["serverName"], json!("example.com"));
        assert_eq!(v["publicKey"], json!("pk"));
        assert_eq!(v["dest"], json!("target.example:443"), "target 优先于 dest");
        assert_eq!(v["serverNames"], json!(["a.example"]));
        assert_eq!(v["shortIds"], json!(["ab"]));
        assert_eq!(v["maxTimeDiff"], json!(5000));
        assert_eq!(v["xver"], json!(1));
    }

    #[test]
    fn uuid_official_length_and_hex_rules() {
        assert!(check_uuid_official("").is_err());
        assert!(
            check_uuid_official("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_ok(),
            "30 字符走 SHA1 派生"
        );
        assert!(
            check_uuid_official("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err(),
            "31 字符非法"
        );
        assert!(check_uuid_official("0123456789abcdef0123456789abcdef").is_ok());
        assert!(check_uuid_official("01234567-89ab-cdef-0123-456789abcdef").is_ok());

        let err = check_uuid_official("0123456789abcdef0123456789abcdeg").unwrap_err();
        assert_eq!(err, "encoding/hex: invalid byte: U+0067 'g'");
        // 35 字符进分组解析但末组只剩 11 位，长度不够即整串非法。
        assert_eq!(
            check_uuid_official("01234567-89ab-cdef-0123-456789abcde").unwrap_err(),
            "common/uuid: invalid UUID: 01234567-89ab-cdef-0123-456789abcde"
        );
    }

    #[test]
    fn sockopt_domain_strategy_rejected_both_directions() {
        let ss: config::StreamSettings =
            serde_json::from_value(json!({"sockopt": {"domainStrategy": "nope"}})).unwrap();
        let e = check_sockopt_domain_in("in", &ss).unwrap_err();
        assert_eq!(
            e,
            "infra/conf: failed to build inbound config with tag in > \
infra/conf: Failed to build sockopt. > infra/conf: unsupported domain strategy: nope"
        );
        let e = check_sockopt_domain_out("", &ss).unwrap_err();
        assert_eq!(
            e,
            "infra/conf: failed to build outbound config with tag  > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build sockopt. > infra/conf: unsupported domain strategy: nope"
        );

        // 大小写不敏感、空值放行，与官方一致。
        for ok in ["", "AsIs", "UseIPv4v6", "forceipv6"] {
            let ss: config::StreamSettings =
                serde_json::from_value(json!({"sockopt": {"domainStrategy": ok}})).unwrap();
            assert!(check_sockopt_domain_in("in", &ss).is_ok(), "{ok}");
            assert!(check_sockopt_domain_out("out", &ss).is_ok(), "{ok}");
        }
    }

    #[test]
    fn domain_strategy_and_ip_literal() {
        assert!(is_domain_strategy(""));
        assert!(is_domain_strategy("ASIS"));
        assert!(is_domain_strategy("UseIPv6v4"));
        assert!(is_domain_strategy("forceip"));
        assert!(!is_domain_strategy("useipv5"));
        assert!(!is_domain_strategy(" asis"));

        assert!(is_ip_literal("1.2.3.4"));
        assert!(is_ip_literal("::1"));
        assert!(!is_ip_literal("1.2.3.4:80"));
        assert!(!is_ip_literal("example.com"));
    }

    #[test]
    fn base64_corrupt_index_matches_go() {
        // 合法输入。
        assert_eq!(go_b64_corrupt_index(b"aGVsbG8=", false, true), None);
        assert_eq!(go_b64_corrupt_index(b"", false, true), None);
        assert_eq!(
            go_b64_corrupt_index(b"\r\n\n", false, true),
            None,
            "纯换行视作空"
        );
        assert_eq!(
            go_b64_corrupt_index(b"\n\naGVsbG8=\n", false, true),
            None,
            "换行被跳过"
        );
        // Raw 编码允许省略填充。
        assert_eq!(go_b64_corrupt_index(b"aGVsbG8", false, false), None);
        // 标准编码缺填充时报在四个字符的起点。
        assert_eq!(go_b64_corrupt_index(b"aGVsbG8", false, true), Some(4));
        // 首字符非法。
        assert_eq!(go_b64_corrupt_index(b"****", false, true), Some(0));
        assert_eq!(go_b64_corrupt_index(b"\taGVsbG8=", false, true), Some(0));
        // URL 与标准字母表不通用。
        assert_eq!(go_b64_corrupt_index(b"-_-_", false, true), Some(0));
        assert_eq!(go_b64_corrupt_index(b"-_-_", true, false), None);
        assert_eq!(go_b64_corrupt_index(b"+/+/", true, false), Some(0));
    }

    #[test]
    fn wireguard_key_errors() {
        assert_eq!(
            parse_wireguard_key_error("").unwrap(),
            "key must not be empty"
        );
        // 64 位 hex 直接通过，不走 base64。
        let hex64 = "0".repeat(64);
        assert_eq!(parse_wireguard_key_error(&hex64), None);
        assert_eq!(
            parse_wireguard_key_error(
                "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
            ),
            None
        );
        // 43 字符 + 一个尾部 '=' 是标准 Raw 长度。
        let b64 = format!("{}=", "A".repeat(43));
        assert_eq!(parse_wireguard_key_error(&b64), None);
        let err = parse_wireguard_key_error("!!!").unwrap();
        assert_eq!(
            err,
            "failed to deserialize key > illegal base64 data at input byte 0"
        );
    }

    #[test]
    fn base64_checks_and_normalization() {
        assert!(go_base64_check("aGVsbG8=").is_ok());
        assert_eq!(
            go_base64_check("aGVsbG8").unwrap_err(),
            "illegal base64 data at input byte 4"
        );
        // URL 安全字母表检查会先把 +/ 归一化。
        assert!(go_base64_url_check("a-b_").is_ok());
        assert!(go_base64_url_check("a+b/").is_ok());
        assert!(go_base64_url_check("a+b/==").is_ok());
        assert!(go_base64_url_check("a*b").is_err());

        assert_eq!(hex_decode("0aFF").unwrap(), vec![0x0a, 0xff]);
        assert!(hex_decode("0").is_err());
        assert!(hex_decode("zz").is_err());
        assert!(go_hex_check("0aFF").is_ok());
        assert_eq!(
            go_hex_check("abc").unwrap_err(),
            "encoding/hex: odd length hex string"
        );
        assert_eq!(
            go_hex_check("0g").unwrap_err(),
            "encoding/hex: invalid byte: U+0067 'g'"
        );
    }

    #[test]
    fn split_host_port_and_port_errors() {
        assert_eq!(
            go_split_host_port("1.2.3.4:80").unwrap(),
            ("1.2.3.4".to_string(), "80".to_string())
        );
        assert_eq!(
            go_split_host_port("[::1]:443").unwrap(),
            ("::1".to_string(), "443".to_string())
        );
        assert_eq!(
            go_split_host_port("example.com:").unwrap(),
            ("example.com".to_string(), String::new())
        );
        assert_eq!(
            go_split_host_port("1.2.3.4").unwrap_err(),
            "address 1.2.3.4: missing port in address"
        );
        assert_eq!(
            go_split_host_port("::1:80").unwrap_err(),
            "address ::1:80: too many colons in address"
        );
        assert_eq!(
            go_split_host_port("[::1]80").unwrap_err(),
            "address [::1]80: missing port in address"
        );
        assert_eq!(
            go_split_host_port("[::1").unwrap_err(),
            "address [::1: missing ']' in address"
        );

        assert_eq!(go_port_from_string("443").unwrap(), 443);
        assert_eq!(go_port_from_string("0").unwrap(), 0);
        assert_eq!(go_port_from_string("65535").unwrap(), 65535);
        assert_eq!(
            go_port_from_string("65536").unwrap_err(),
            "common/net: invalid port range: 65536"
        );
        assert_eq!(
            go_port_from_string("http").unwrap_err(),
            "common/net: invalid port range: http"
        );
        assert_eq!(
            go_port_from_string("-1").unwrap_err(),
            "common/net: invalid port range: -1"
        );
    }

    #[test]
    fn freedom_range_parsing() {
        assert_eq!(freedom_range_string("114").unwrap(), (114, 114));
        assert_eq!(freedom_range_string("114-514").unwrap(), (114, 514));
        assert_eq!(freedom_range_string("-1919--810").unwrap(), (-1919, -810));
        assert_eq!(freedom_range_string("").unwrap(), (0, 0));
        assert!(freedom_range_string("1-2-3").is_err());
        assert_eq!(
            freedom_range_string("abc").unwrap_err(),
            "infra/conf: invalid range string: abc"
        );

        assert_eq!(freedom_range_value(&IntRange::Int(7)).unwrap(), (7, 7));
        assert_eq!(
            freedom_range_value(&IntRange::Str("1-2".into())).unwrap(),
            (1, 2)
        );
        assert_eq!(
            freedom_range_value(&IntRange::Pair { from: 3, to: 9 }).unwrap(),
            (3, 9)
        );
        let bad = freedom_range_value(&IntRange::Str("x".into())).unwrap_err();
        assert!(bad.starts_with("Invalid integer range"), "{bad}");
        assert!(freedom_range_value(&IntRange::Any(json!(null))).is_err());
    }

    #[test]
    fn json_kind_and_duration_errors() {
        assert_eq!(go_json_kind(&json!(null)), "null");
        assert_eq!(go_json_kind(&json!(true)), "bool");
        assert_eq!(go_json_kind(&json!(1)), "number");
        assert_eq!(go_json_kind(&json!("x")), "string");
        assert_eq!(go_json_kind(&json!([])), "array");
        assert_eq!(go_json_kind(&json!({})), "object");
        assert_eq!(go_json_number(&json!(1.50)).as_deref(), Some("1.5"));
        assert_eq!(go_json_number(&json!("1")), None);

        assert!(go_duration_field(&json!("1.5s")).is_ok());
        assert!(go_duration_field(&json!("0")).is_ok());
        assert_eq!(
            go_duration_field(&json!(5)).unwrap_err(),
            "invalid duration: 5"
        );
        assert!(go_duration_field(&json!("bogus")).is_err());
    }

    #[test]
    fn dns_qtype_expansion() {
        assert_eq!(expand_dns_qtypes(&json!(1)).unwrap(), vec![1]);
        assert_eq!(expand_dns_qtypes(&json!("28")).unwrap(), vec![28]);
        assert_eq!(expand_dns_qtypes(&json!("1-3")).unwrap(), vec![1, 2, 3]);
        assert_eq!(
            expand_dns_qtypes(&json!([1, "2-4"])).unwrap(),
            vec![1, 2, 3, 4]
        );
        assert!(expand_dns_qtypes(&json!("bogus")).is_err());
        assert!(expand_dns_qtypes(&json!([65, "x"])).is_err());
    }

    #[test]
    fn private_domain_detection() {
        assert!(is_private_domain("localhost"));
        assert!(is_private_domain("LOCALHOST."));
        assert!(is_private_domain("printer.local"));
        assert!(is_private_domain("box.home.arpa"));
        assert!(is_private_domain("a.example"));
        // 单标签域名：首字符必须是小写字母，末字符是字母或数字。
        assert!(is_private_domain("router"));
        assert!(is_private_domain("r2d2"));
        assert!(!is_private_domain("-bad"));
        assert!(!is_private_domain("1st"));
        assert!(!is_private_domain("has_underscore"));
        assert!(!is_private_domain("google.com"));
        assert!(!is_private_domain(""));
    }

    #[test]
    fn requires_transport_security_by_address_family() {
        // 缺省/空地址视为需要安全传输。
        assert!(requires_transport_security(None));
        assert!(requires_transport_security(Some("")));
        // 公网 IP 需要。
        assert!(requires_transport_security(Some("8.8.8.8")));
        assert!(requires_transport_security(Some("2001:db8::1")));
        // 私网/环回/链路本地 IPv4 不需要。
        assert!(!requires_transport_security(Some("10.0.0.1")));
        assert!(!requires_transport_security(Some("192.168.1.1")));
        assert!(!requires_transport_security(Some("172.16.5.4")));
        assert!(!requires_transport_security(Some("127.0.0.1")));
        assert!(!requires_transport_security(Some("169.254.1.1")));
        // 唯一本地/环回/链路本地 IPv6 不需要。
        assert!(!requires_transport_security(Some("fc00::1")));
        assert!(!requires_transport_security(Some("fd00::1")));
        assert!(!requires_transport_security(Some("::1")));
        assert!(!requires_transport_security(Some("fe80::1")));
        // 私有域名不需要，公网域名需要。
        assert!(!requires_transport_security(Some("localhost")));
        assert!(!requires_transport_security(Some("printer.local")));
        assert!(requires_transport_security(Some("google.com")));
    }

    #[test]
    fn hex_decode_accepts_even_hex_and_rejects_bad() {
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
        assert_eq!(hex_decode("00").unwrap(), vec![0x00]);
        assert_eq!(
            hex_decode("deadbeef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        // 大写同样支持。
        assert_eq!(
            hex_decode("DEADBEEF").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(hex_decode("ff").unwrap(), vec![0xff]);
        // 奇数长度、非法字符均报错。
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        assert!(hex_decode("0g").is_err());
    }

    #[test]
    fn b64_url_decode_normalizes_standard_and_padding() {
        assert_eq!(b64_url_decode("").unwrap(), Vec::<u8>::new());
        assert_eq!(b64_url_decode("Zg").unwrap(), b"f");
        assert_eq!(b64_url_decode("Zm9v").unwrap(), b"foo");
        // 标准 base64 的 +/ 与 = 填充被归一化/剔除。
        assert_eq!(b64_url_decode("-w").unwrap(), vec![0xfb]);
        assert_eq!(b64_url_decode("+w==").unwrap(), vec![0xfb]);
        assert_eq!(b64_url_decode("Zg==").unwrap(), b"f");
        // 非法字符报错。
        assert!(b64_url_decode("!!!").is_err());
    }

    #[test]
    fn strategy_parse_err_keeps_go_prefix() {
        assert_eq!(
            strategy_parse_err("bad"),
            "infra/conf: failed to build routing configuration > \
infra/conf: failed to parse to strategy config. > bad"
        );
    }

    fn mk_noise_item(
        kind: &str,
        packet: Option<&str>,
        delay: Option<IntRange>,
        apply_to: Option<&str>,
    ) -> config::FreedomNoise {
        config::FreedomNoise {
            kind: Some(kind.to_string()),
            packet: packet.map(str::to_string),
            delay,
            apply_to: apply_to.map(str::to_string),
        }
    }

    fn mk_noise_out(noises: Option<Vec<config::FreedomNoise>>) -> config::OutSettings {
        config::OutSettings {
            noises,
            ..Default::default()
        }
    }

    #[test]
    fn noise_cfgs_none_and_empty_list() {
        assert!(noise_cfgs_from(&mk_noise_out(None)).is_empty());
        assert!(noise_cfgs_from(&mk_noise_out(Some(vec![]))).is_empty());
    }

    #[test]
    fn noise_cfgs_rand_range_delay_and_apply_to() {
        let st = mk_noise_out(Some(vec![mk_noise_item(
            "rand",
            Some("10-20"),
            Some(IntRange::Str("5-9".into())),
            Some("ipv4"),
        )]));
        let cfgs = noise_cfgs_from(&st);
        assert_eq!(cfgs.len(), 1);
        assert_eq!(
            cfgs[0],
            freedom_noise::NoiseCfg {
                apply_to: freedom_noise::ApplyTo::V4,
                packet: None,
                len_min: 10,
                len_max: 20,
                delay_min: 5,
                delay_max: 9,
            }
        );
    }

    #[test]
    fn noise_cfgs_str_packet_defaults_apply_to_all() {
        let st = mk_noise_out(Some(vec![mk_noise_item("str", Some("hello"), None, None)]));
        let cfgs = noise_cfgs_from(&st);
        assert_eq!(cfgs.len(), 1);
        assert_eq!(cfgs[0].packet, Some(b"hello".to_vec()));
        assert_eq!(cfgs[0].apply_to, freedom_noise::ApplyTo::All);
        assert_eq!((cfgs[0].len_min, cfgs[0].len_max), (0, 0));
        assert_eq!((cfgs[0].delay_min, cfgs[0].delay_max), (0, 0));
    }

    #[test]
    fn noise_cfgs_hex_and_base64_packets() {
        let st = mk_noise_out(Some(vec![
            mk_noise_item("hex", Some("deadbeef"), None, None),
            mk_noise_item("base64", Some("Zm9v"), None, None),
        ]));
        let cfgs = noise_cfgs_from(&st);
        assert_eq!(cfgs.len(), 2);
        assert_eq!(cfgs[0].packet, Some(vec![0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(cfgs[1].packet, Some(b"foo".to_vec()));
    }

    #[test]
    fn noise_cfgs_invalid_hex_base64_skipped() {
        let st = mk_noise_out(Some(vec![
            mk_noise_item("hex", Some("abc"), None, None),
            mk_noise_item("base64", Some("!!!"), None, None),
        ]));
        assert!(noise_cfgs_from(&st).is_empty());
    }

    #[test]
    fn noise_cfgs_unknown_kind_skipped_even_with_packet() {
        let st = mk_noise_out(Some(vec![
            mk_noise_item("bogus", None, None, None),
            mk_noise_item("weird", Some("x"), None, None),
        ]));
        assert!(noise_cfgs_from(&st).is_empty());
    }

    #[test]
    fn noise_cfgs_rand_bad_length_range_emits_zero() {
        let st = mk_noise_out(Some(vec![mk_noise_item("rand", Some("bad"), None, None)]));
        let cfgs = noise_cfgs_from(&st);
        assert_eq!(cfgs.len(), 1, "rand 类型不因长度串非法而跳过");
        assert_eq!(cfgs[0].packet, None);
        assert_eq!((cfgs[0].len_min, cfgs[0].len_max), (0, 0));
    }

    #[test]
    fn noise_cfgs_bad_delay_falls_back_to_zero() {
        let st = mk_noise_out(Some(vec![mk_noise_item(
            "str",
            Some("a"),
            Some(IntRange::Str("bad".into())),
            None,
        )]));
        let cfgs = noise_cfgs_from(&st);
        assert_eq!(cfgs.len(), 1);
        assert_eq!((cfgs[0].delay_min, cfgs[0].delay_max), (0, 0));
    }

    #[test]
    fn noise_cfgs_apply_to_aliases_and_case() {
        let st = mk_noise_out(Some(vec![
            mk_noise_item("str", Some("a"), None, Some("ipv6")),
            mk_noise_item("str", Some("b"), None, Some("IPV4")),
            mk_noise_item("str", Some("c"), None, Some("all")),
            mk_noise_item("str", Some("d"), None, Some("")),
        ]));
        let cfgs = noise_cfgs_from(&st);
        assert_eq!(cfgs.len(), 4);
        assert_eq!(cfgs[0].apply_to, freedom_noise::ApplyTo::V6);
        assert_eq!(cfgs[1].apply_to, freedom_noise::ApplyTo::V4);
        assert_eq!(cfgs[2].apply_to, freedom_noise::ApplyTo::All);
        assert_eq!(cfgs[3].apply_to, freedom_noise::ApplyTo::All);
    }

    #[test]
    fn noise_cfgs_negative_ranges_clamped() {
        let st = mk_noise_out(Some(vec![mk_noise_item(
            "rand",
            Some("-5-10"),
            Some(IntRange::Str("-3-9".into())),
            None,
        )]));
        let cfgs = noise_cfgs_from(&st);
        assert_eq!(cfgs.len(), 1);
        assert_eq!((cfgs[0].len_min, cfgs[0].len_max), (0, 10));
        assert_eq!((cfgs[0].delay_min, cfgs[0].delay_max), (0, 9));
    }
}

#[cfg(test)]
mod validate_mask_chain_gap_tests {
    use super::*;
    use crate::conf::config::IntRange;

    fn entry(kind: &str) -> config::MaskEntry {
        config::MaskEntry {
            kind: kind.to_string(),
            settings: None,
        }
    }

    #[test]
    fn empty_chain_is_ok_for_both_directions() {
        assert!(validate_mask_chain("p", &[], TCP_MASK_KINDS, false).is_ok());
        assert!(validate_mask_chain("p", &[], UDP_MASK_KINDS, true).is_ok());
    }

    #[test]
    fn validate_finalmask_empty_settings_is_ok() {
        let fm = config::FinalMaskSettings::default();
        assert!(validate_finalmask("p", &fm).is_ok());
    }

    #[test]
    fn unknown_mask_kind_reports_official_unknown_config_id() {
        let chain = vec![entry("bogus")];
        let err = validate_mask_chain("finalmask", &chain, TCP_MASK_KINDS, false)
            .expect_err("未知 type 必须报错");
        assert!(err.contains("unknown config id: bogus"), "{err}");
        assert!(err.contains("type bogus"), "{err}");
        assert!(err.contains("finalmask > infra/conf"), "{err}");
    }

    #[test]
    fn unknown_mask_kind_on_udp_chain_keeps_prefix_and_kind() {
        let chain = vec![entry("mystery")];
        let err = validate_mask_chain("udp", &chain, UDP_MASK_KINDS, true)
            .expect_err("未知 type 必须报错");
        assert!(err.contains("unknown config id: mystery"), "{err}");
        assert!(err.contains("udp > infra/conf"), "{err}");
    }

    #[test]
    fn first_unknown_kind_short_circuits_chain() {
        let chain = vec![entry("aaa"), entry("bbb")];
        let err = validate_mask_chain("p", &chain, TCP_MASK_KINDS, false).unwrap_err();
        assert!(err.contains("unknown config id: aaa"), "{err}");
        assert!(!err.contains("bbb"), "短路后不应出现第二个 kind: {err}");
    }

    #[test]
    fn validate_finalmask_propagates_tcp_chain_error() {
        let fm = config::FinalMaskSettings {
            tcp: vec![entry("bogus")],
            ..Default::default()
        };
        let err = validate_finalmask("fm", &fm).unwrap_err();
        assert!(err.contains("unknown config id: bogus"), "{err}");
        assert!(err.contains("fm > infra/conf"), "{err}");
    }

    #[test]
    fn fragment_cfg_tlshello_and_full_ranges() {
        let f = config::FreedomFragment {
            packets: Some("TLSHello".to_string()),
            length: Some(IntRange::Str("100-200".into())),
            interval: Some(IntRange::Str("10-20".into())),
            max_split: Some(IntRange::Pair { from: 2, to: 4 }),
        };
        let cfg = fragment_cfg_from(&f).expect("合法分片配置");
        assert_eq!(cfg.packets_from, 0);
        assert_eq!(cfg.packets_to, 1);
        assert_eq!(cfg.length_min, 100);
        assert_eq!(cfg.length_max, 200);
        assert_eq!(cfg.interval_min, 10);
        assert_eq!(cfg.interval_max, 20);
        assert_eq!(cfg.max_split_min, 2);
        assert_eq!(cfg.max_split_max, 4);
    }

    #[test]
    fn fragment_cfg_empty_packets_integer_ranges_default_maxsplit() {
        let f = config::FreedomFragment {
            packets: Some(String::new()),
            length: Some(IntRange::Int(50)),
            interval: Some(IntRange::Int(5)),
            max_split: None,
        };
        let cfg = fragment_cfg_from(&f).unwrap();
        assert_eq!((cfg.packets_from, cfg.packets_to), (0, 0));
        assert_eq!((cfg.length_min, cfg.length_max), (50, 50));
        assert_eq!((cfg.interval_min, cfg.interval_max), (5, 5));
        assert_eq!((cfg.max_split_min, cfg.max_split_max), (0, 0));
    }

    #[test]
    fn fragment_cfg_custom_packet_range() {
        let f = config::FreedomFragment {
            packets: Some("3-7".into()),
            length: Some(IntRange::Int(1)),
            interval: Some(IntRange::Int(1)),
            max_split: None,
        };
        let cfg = fragment_cfg_from(&f).unwrap();
        assert_eq!((cfg.packets_from, cfg.packets_to), (3, 7));
    }

    #[test]
    fn fragment_cfg_missing_length_returns_none() {
        let f = config::FreedomFragment {
            packets: Some(String::new()),
            length: None,
            interval: Some(IntRange::Int(1)),
            max_split: None,
        };
        assert!(fragment_cfg_from(&f).is_none());
    }

    #[test]
    fn fragment_cfg_missing_interval_returns_none() {
        let f = config::FreedomFragment {
            packets: Some(String::new()),
            length: Some(IntRange::Int(1)),
            interval: None,
            max_split: None,
        };
        assert!(fragment_cfg_from(&f).is_none());
    }

    #[test]
    fn fragment_cfg_invalid_length_returns_none() {
        let f = config::FreedomFragment {
            packets: Some(String::new()),
            length: Some(IntRange::Str("bad".into())),
            interval: Some(IntRange::Int(1)),
            max_split: None,
        };
        assert!(fragment_cfg_from(&f).is_none());
    }

    #[test]
    fn fragment_cfg_invalid_packet_range_returns_none() {
        let f = config::FreedomFragment {
            packets: Some("abc".into()),
            length: Some(IntRange::Int(1)),
            interval: Some(IntRange::Int(1)),
            max_split: None,
        };
        assert!(fragment_cfg_from(&f).is_none());
    }

    #[test]
    fn fragment_cfg_bad_maxsplit_falls_back_to_zero() {
        let f = config::FreedomFragment {
            packets: Some(String::new()),
            length: Some(IntRange::Int(10)),
            interval: Some(IntRange::Int(1)),
            max_split: Some(IntRange::Str("bad".into())),
        };
        let cfg = fragment_cfg_from(&f).expect("非法 maxSplit 应回退而非整体失败");
        assert_eq!((cfg.max_split_min, cfg.max_split_max), (0, 0));
    }

    #[test]
    fn fragment_cfg_negative_interval_and_maxsplit_clamped() {
        let f = config::FreedomFragment {
            packets: Some(String::new()),
            length: Some(IntRange::Int(10)),
            interval: Some(IntRange::Str("-3-9".into())),
            max_split: Some(IntRange::Str("-5-10".into())),
        };
        let cfg = fragment_cfg_from(&f).unwrap();
        assert_eq!((cfg.interval_min, cfg.interval_max), (0, 9));
        assert_eq!((cfg.max_split_min, cfg.max_split_max), (0, 10));
    }
}

#[cfg(test)]
mod balancer_strategy_gap_tests {
    use super::*;
    use crate::conf::config::BalancerStrategy;
    use serde_json::{json, Value};

    #[test]
    fn empty_strategy_settings_accepts_null_and_object() {
        assert!(validate_empty_strategy_settings(None).is_ok());
        assert!(validate_empty_strategy_settings(Some(&Value::Null)).is_ok());
        assert!(validate_empty_strategy_settings(Some(&json!({}))).is_ok());
        // 对象里的未知字段被忽略。
        assert!(validate_empty_strategy_settings(Some(&json!({"unknown": 1}))).is_ok());
    }

    #[test]
    fn empty_strategy_settings_rejects_non_object() {
        for (v, kind) in [
            (json!("x"), "string"),
            (json!([1]), "array"),
            (json!(1), "number"),
            (json!(true), "bool"),
        ] {
            let err = validate_empty_strategy_settings(Some(&v)).unwrap_err();
            assert!(
                err.contains(&format!(
                    "cannot unmarshal {kind} into Go value of type conf.strategyEmptyConfig"
                )),
                "{v} -> {err}"
            );
        }
    }

    #[test]
    fn least_load_none_null_and_empty_object_ok() {
        assert!(validate_least_load_settings(None).is_ok());
        assert!(validate_least_load_settings(Some(&Value::Null)).is_ok());
        assert!(validate_least_load_settings(Some(&json!({}))).is_ok());
    }

    #[test]
    fn least_load_rejects_non_object() {
        let err = validate_least_load_settings(Some(&json!([]))).unwrap_err();
        assert!(
            err.contains(
                "cannot unmarshal array into Go value of type conf.strategyLeastLoadConfig"
            ),
            "{err}"
        );
    }

    #[test]
    fn least_load_costs_type_errors() {
        // costs 非数组。
        let err = validate_least_load_settings(Some(&json!({"costs": "x"}))).unwrap_err();
        assert!(
            err.contains("strategyLeastLoadConfig.costs of type []*router.StrategyWeight"),
            "{err}"
        );
        assert!(err.contains("cannot unmarshal string"), "{err}");
        // 数组元素非对象。
        let err = validate_least_load_settings(Some(&json!({"costs": [1]}))).unwrap_err();
        assert!(
            err.contains("costs.0 of type router.StrategyWeight"),
            "{err}"
        );
        assert!(err.contains("cannot unmarshal number"), "{err}");
        // 单个 weight 字段类型错误。
        for (v, field, ty, kind) in [
            (
                json!({"costs": [{"regexp": "yes"}]}),
                "costs.0.regexp",
                "bool",
                "string",
            ),
            (
                json!({"costs": [{"match": 123}]}),
                "costs.0.match",
                "string",
                "number",
            ),
            (
                json!({"costs": [{"value": "x"}]}),
                "costs.0.value",
                "float32",
                "string",
            ),
        ] {
            let err = validate_least_load_settings(Some(&v)).unwrap_err();
            assert!(err.contains(field), "{field} -> {err}");
            assert!(err.contains(&format!("of type {ty}")), "{field} -> {err}");
            assert!(
                err.contains(&format!("cannot unmarshal {kind}")),
                "{field} -> {err}"
            );
        }
    }

    #[test]
    fn least_load_costs_valid_and_unknown_fields() {
        let ok = json!({"costs": [
            {"regexp": true, "match": "^a", "value": 1.5},
            {"unknown": 1, "match": "b"}
        ]});
        assert!(validate_least_load_settings(Some(&ok)).is_ok());
    }

    #[test]
    fn least_load_baselines_and_max_rtt() {
        // baselines 非数组。
        let err = validate_least_load_settings(Some(&json!({"baselines": "1s"}))).unwrap_err();
        assert!(
            err.contains("baselines of type []duration.Duration"),
            "{err}"
        );
        // baselines 元素非字符串 duration。
        let err = validate_least_load_settings(Some(&json!({"baselines": [123]}))).unwrap_err();
        assert!(err.contains("failed to parse to strategy config"), "{err}");
        // 合法 baselines。
        assert!(validate_least_load_settings(Some(&json!({"baselines": ["1s", "500ms"]}))).is_ok());
        // maxRTT 非字符串。
        let err = validate_least_load_settings(Some(&json!({"maxRTT": 123}))).unwrap_err();
        assert!(err.contains("invalid duration"), "{err}");
        // maxRTT 合法。
        assert!(validate_least_load_settings(Some(&json!({"maxRTT": "2s"}))).is_ok());
    }

    #[test]
    fn least_load_expected_int32_range() {
        for n in [0, 100, i32::MAX as i64, i32::MIN as i64] {
            let v = json!({"expected": n});
            assert!(
                validate_least_load_settings(Some(&v)).is_ok(),
                "expected={n}"
            );
        }
        for n in [i32::MAX as i64 + 1, i32::MIN as i64 - 1] {
            let v = json!({"expected": n});
            let err = validate_least_load_settings(Some(&v)).unwrap_err();
            assert!(err.contains("expected of type int32"), "{n} -> {err}");
        }
        let err = validate_least_load_settings(Some(&json!({"expected": "100"}))).unwrap_err();
        assert!(err.contains("expected of type int32"), "{err}");
        assert!(err.contains("string"), "{err}");
    }

    #[test]
    fn least_load_tolerance_and_unknown_top_level() {
        let err = validate_least_load_settings(Some(&json!({"tolerance": "0.5"}))).unwrap_err();
        assert!(err.contains("tolerance of type float64"), "{err}");
        assert!(err.contains("cannot unmarshal string"), "{err}");
        assert!(validate_least_load_settings(Some(&json!({"tolerance": 0.5}))).is_ok());
        // 未知顶层字段忽略。
        assert!(validate_least_load_settings(Some(&json!({"unknown": 123}))).is_ok());
        // 完整合法组合。
        let full = json!({
            "costs": [{"regexp": true, "match": "a", "value": 1.0}],
            "baselines": ["1s"],
            "maxRTT": "2s",
            "expected": 100,
            "tolerance": 0.5
        });
        assert!(validate_least_load_settings(Some(&full)).is_ok());
    }

    fn balancer_strategy(kind: Option<&str>, settings: Option<Value>) -> BalancerStrategy {
        BalancerStrategy {
            kind: kind.map(str::to_string),
            settings,
        }
    }

    #[test]
    fn balancer_strategy_dispatch() {
        // 空 / random / leastping / roundrobin 及大小写归一。
        for k in [
            None,
            Some(""),
            Some("random"),
            Some("leastping"),
            Some("roundrobin"),
            Some("RANDOM"),
            Some("LeastPing"),
        ] {
            assert!(
                validate_balancer_strategy(&balancer_strategy(k, None)).is_ok(),
                "kind={k:?}"
            );
        }
        // leastload 合法与非法 settings 透传。
        assert!(validate_balancer_strategy(&balancer_strategy(
            Some("leastload"),
            Some(json!({"expected": 1}))
        ))
        .is_ok());
        let err = validate_balancer_strategy(&balancer_strategy(
            Some("leastload"),
            Some(json!({"expected": 99999999999i64})),
        ))
        .unwrap_err();
        assert!(err.contains("expected of type int32"), "{err}");
        // 未知策略报错。
        let err = validate_balancer_strategy(&balancer_strategy(Some("bogus"), None)).unwrap_err();
        assert!(err.contains("unknown balancing strategy: bogus"), "{err}");
        assert!(
            err.starts_with("infra/conf: failed to build routing configuration > "),
            "{err}"
        );
    }
}

#[cfg(test)]
mod outbound_detour_extract_gap_tests {
    use super::*;
    use crate::conf::config::{self, AddressValue, TrojanServer, VNext};

    // ---------- validate_out_detour ----------

    #[test]
    fn oed_detour_empty_outbound_ok() {
        let o = config::Outbound::default();
        assert!(validate_out_detour(&o).is_ok());
    }

    #[test]
    fn oed_detour_proxy_settings_removed_with_tag_prefix() {
        let o = config::Outbound {
            tag: Some("my-tag".to_string()),
            proxy_settings: Some(serde_json::json!({})),
            ..Default::default()
        };
        let err = validate_out_detour(&o).unwrap_err();
        assert!(
            err.contains("failed to build outbound config with tag my-tag"),
            "{err}"
        );
        assert!(err.contains("proxySettings"), "{err}");
        assert!(err.contains("removed and migrated"), "{err}");
    }

    #[test]
    fn oed_detour_target_strategy_known_values_ok() {
        for v in [
            "asis",
            "UseIP",
            "useipv4",
            "FORCEIPV6",
            "useipv4v6",
            "forceipv6v4",
            "useipv6v4",
        ] {
            let o = config::Outbound {
                target_strategy: Some(v.to_string()),
                ..Default::default()
            };
            assert!(validate_out_detour(&o).is_ok(), "策略 {v} 应合法");
        }
    }

    #[test]
    fn oed_detour_target_strategy_unknown_rejected() {
        let o = config::Outbound {
            tag: Some("t".to_string()),
            target_strategy: Some("bogus".to_string()),
            ..Default::default()
        };
        let err = validate_out_detour(&o).unwrap_err();
        assert!(
            err.contains("unsupported target domain strategy: bogus"),
            "{err}"
        );
        assert!(
            err.starts_with("infra/conf: failed to build outbound config with tag t > "),
            "{err}"
        );
    }

    #[test]
    fn oed_detour_send_through_ip_special_and_cidr_ok() {
        for v in [
            "1.2.3.4",
            "::1",
            "2001:db8::1",
            "origin",
            "srcip",
            "10.0.0.0/8",
            "2001:db8::/32",
            "garbage/24",
        ] {
            let o = config::Outbound {
                send_through: Some(v.to_string()),
                ..Default::default()
            };
            assert!(validate_out_detour(&o).is_ok(), "sendThrough {v} 应放行");
        }
    }

    #[test]
    fn oed_detour_send_through_bad_domain_rejected() {
        let o = config::Outbound {
            send_through: Some("example.com".to_string()),
            ..Default::default()
        };
        let err = validate_out_detour(&o).unwrap_err();
        assert!(err.contains("unable to send through: example.com"), "{err}");
    }

    // ---------- out_servers ----------

    #[test]
    fn oed_out_servers_flat_address_overrides_and_maps_fields() {
        let st = config::OutSettings {
            address: Some(AddressValue::One("1.2.3.4".to_string())),
            port: Some(443),
            password: Some("pw".to_string()),
            pass: Some("p".to_string()),
            method: Some("aes-256-gcm".to_string()),
            user: Some("u".to_string()),
            flow: Some("xtls".to_string()),
            ..Default::default()
        };
        let v = out_servers(&st);
        assert_eq!(v.len(), 1);
        let s = &v[0];
        assert_eq!(s.address.as_deref(), Some("1.2.3.4"));
        assert_eq!(s.port, Some(443));
        assert_eq!(s.password.as_deref(), Some("pw"), "password 优先于 pass");
        assert_eq!(s.method.as_deref(), Some("aes-256-gcm"));
        assert_eq!(s.flow.as_deref(), Some("xtls"));
        assert_eq!(s.users.len(), 1, "扁平 user 非空时塞一个 users 元素");
        assert_eq!(s.users[0].pass.as_deref(), Some("p"));
    }

    #[test]
    fn oed_out_servers_flat_password_falls_back_to_pass() {
        let st = config::OutSettings {
            address: Some(AddressValue::One("1.2.3.4".to_string())),
            password: None,
            pass: Some("legacy".to_string()),
            ..Default::default()
        };
        let v = out_servers(&st);
        assert_eq!(v[0].password.as_deref(), Some("legacy"));
    }

    #[test]
    fn oed_out_servers_flat_without_user_has_empty_users() {
        let st = config::OutSettings {
            address: Some(AddressValue::One("1.2.3.4".to_string())),
            user: None,
            ..Default::default()
        };
        assert!(out_servers(&st)[0].users.is_empty());
    }

    #[test]
    fn oed_out_servers_clones_servers_when_no_address() {
        let st = config::OutSettings {
            address: None,
            servers: Some(vec![
                TrojanServer {
                    address: Some("a".to_string()),
                    port: Some(1),
                    password: Some("p1".to_string()),
                    method: None,
                    users: vec![],
                    flow: None,
                },
                TrojanServer {
                    address: Some("b".to_string()),
                    port: Some(2),
                    password: None,
                    method: Some("m".to_string()),
                    users: vec![],
                    flow: None,
                },
            ]),
            ..Default::default()
        };
        let v = out_servers(&st);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].address.as_deref(), Some("a"));
        assert_eq!(v[1].method.as_deref(), Some("m"));
    }

    #[test]
    fn oed_out_servers_flat_default_is_single_endpoint() {
        // 扁平写法永远只有一个端点（address 缺省给零值），旧 `servers` 才可能为空表。
        let flat = out_servers(&config::OutSettings::default());
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[0].address, None);
        let legacy = out_servers(&config::OutSettings {
            servers: Some(Vec::new()),
            ..Default::default()
        });
        assert!(legacy.is_empty());
    }

    // ---------- out_vnexts ----------

    #[test]
    fn oed_out_vnexts_flat_address_builds_single_vnext() {
        let st = config::OutSettings {
            address: Some(AddressValue::One("v.example.com".to_string())),
            port: Some(10080),
            id: Some("uuid-1".to_string()),
            flow: Some("xtls-rprx-vision".to_string()),
            encryption: Some("none".to_string()),
            ..Default::default()
        };
        let v = out_vnexts(&st);
        assert_eq!(v.len(), 1);
        let n = &v[0];
        assert_eq!(n.address.as_deref(), Some("v.example.com"));
        assert_eq!(n.port, 10080);
        assert_eq!(n.users.len(), 1);
        assert_eq!(n.users[0].id, "uuid-1");
        assert_eq!(n.users[0].flow, "xtls-rprx-vision");
        assert_eq!(n.users[0].encryption.as_deref(), Some("none"));
    }

    #[test]
    fn oed_out_vnexts_flat_port_defaults_zero() {
        let st = config::OutSettings {
            address: Some(AddressValue::One("v.example.com".to_string())),
            port: None,
            ..Default::default()
        };
        assert_eq!(out_vnexts(&st)[0].port, 0);
    }

    #[test]
    fn oed_out_vnexts_flat_missing_id_flow_default_empty() {
        let st = config::OutSettings {
            address: Some(AddressValue::One("v.example.com".to_string())),
            id: None,
            flow: None,
            ..Default::default()
        };
        let u = &out_vnexts(&st)[0].users[0];
        assert_eq!(u.id, "");
        assert_eq!(u.flow, "");
    }

    #[test]
    fn oed_out_vnexts_clones_vnext_when_no_address() {
        let st = config::OutSettings {
            address: None,
            vnext: Some(vec![VNext {
                address: Some("h".to_string()),
                port: 443,
                users: vec![],
            }]),
            ..Default::default()
        };
        let v = out_vnexts(&st);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].address.as_deref(), Some("h"));
        assert_eq!(v[0].port, 443);
    }

    #[test]
    fn oed_out_vnexts_flat_default_is_single_endpoint() {
        // 扁平写法恒一个端点：缺省 address 给零值，不再返回空表（旧实现会 panic）。
        let v = out_vnexts(&config::OutSettings::default());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].address, None);
        assert_eq!(v[0].port, 0);
        assert_eq!(v[0].users[0].id, "");
    }

    // ---------- freedom_range_string ----------

    #[test]
    fn oed_freedom_range_string_valid_forms() {
        assert_eq!(freedom_range_string("114").unwrap(), (114, 114));
        assert_eq!(freedom_range_string("0").unwrap(), (0, 0));
        assert_eq!(freedom_range_string("").unwrap(), (0, 0));
        assert_eq!(freedom_range_string("114-514").unwrap(), (114, 514));
        assert_eq!(freedom_range_string("-1919--810").unwrap(), (-1919, -810));
    }

    #[test]
    fn oed_freedom_range_string_invalid_forms() {
        for s in ["abc", "1-a", "1-2-3", "-"] {
            assert!(freedom_range_string(s).is_err(), "区间串 {s} 应报错");
        }
    }

    // ---------- check_inbound_filter ----------

    fn cif_filter_stream(net: Option<&str>, alpn: &[&str]) -> config::StreamSettings {
        let tls = if alpn.is_empty() {
            None
        } else {
            Some(
                serde_json::from_value::<config::TlsSettings>(serde_json::json!({
                    "alpn": alpn
                }))
                .expect("TlsSettings 反序列化"),
            )
        };
        config::StreamSettings {
            network: net.map(str::to_string),
            finalmask: Some(config::FinalMaskSettings {
                tcp: vec![config::MaskEntry {
                    kind: "filter".to_string(),
                    settings: None,
                }],
                udp: vec![],
                ..Default::default()
            }),
            tls_settings: tls,
            ..Default::default()
        }
    }

    #[test]
    fn cif_no_filter_or_non_filter_kind_is_ok() {
        // 完全没有 finalmask。
        assert!(
            check_inbound_filter("vless", "t", &config::StreamSettings::default(), "p").is_ok()
        );
        // 有 finalmask 但链上没有 filter 类型。
        let ss = config::StreamSettings {
            finalmask: Some(config::FinalMaskSettings {
                tcp: vec![config::MaskEntry {
                    kind: "sudoku".to_string(),
                    settings: None,
                }],
                udp: vec![],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(check_inbound_filter("vless", "t", &ss, "p").is_ok());
    }

    #[test]
    fn cif_hysteria_and_tun_bypass_even_with_filter() {
        let ss = cif_filter_stream(Some("udp"), &[]);
        // 协议层 hysteria 放行（UDP 传输，filter 按来源地址丢连接）。
        assert!(check_inbound_filter("hysteria", "t", &ss, "p").is_ok());
        // 网络层 hysteria 放行。
        assert!(
            check_inbound_filter("vless", "t", &cif_filter_stream(Some("hysteria"), &[]), "p")
                .is_ok()
        );
        // tun 协议 / 网络放行（L3 监听没有 TCP accept 层）。
        assert!(check_inbound_filter("tun", "t", &ss, "p").is_ok());
        assert!(
            check_inbound_filter("vless", "t", &cif_filter_stream(Some("tun"), &[]), "p").is_ok()
        );
    }

    #[test]
    fn cif_supported_tcp_family_is_ok() {
        for net in [
            "tcp",
            "raw",
            "ws",
            "httpupgrade",
            "grpc",
            "h2",
            "http",
            "xhttp",
            "masque",
        ] {
            let ss = cif_filter_stream(Some(net), &[]);
            assert!(
                check_inbound_filter("vless", "t", &ss, "p").is_ok(),
                "net={net} 应放行"
            );
        }
        // splithttp 归一为 xhttp，无 h3 时放行。
        assert!(check_inbound_filter(
            "vless",
            "t",
            &cif_filter_stream(Some("splithttp"), &[]),
            "p"
        )
        .is_ok());
        // 白名单协议 + tcp。
        for proto in [
            "vless",
            "vmess",
            "trojan",
            "shadowsocks",
            "socks",
            "http",
            "mixed",
            "dokodemo-door",
            "tunnel",
            "masque",
        ] {
            let ss = cif_filter_stream(Some("tcp"), &[]);
            assert!(
                check_inbound_filter(proto, "t", &ss, "p").is_ok(),
                "proto={proto} 应放行"
            );
        }
    }

    #[test]
    fn cif_unsupported_protocol_or_network_rejected() {
        // 协议不在白名单。
        let ss = cif_filter_stream(Some("tcp"), &[]);
        let err = check_inbound_filter("wireguard", "in-tag", &ss, "inbound[in-tag]").unwrap_err();
        assert!(err.starts_with("inbound[in-tag] >"), "{err}");
        assert!(
            err.contains("finalmask filter is not implemented for inbound in-tag"),
            "{err}"
        );
        // 合法协议但非 TCP 族网络。
        let ss = cif_filter_stream(Some("udp"), &[]);
        let err = check_inbound_filter("vless", "t", &ss, "p").unwrap_err();
        assert!(
            err.contains("finalmask filter is not implemented for inbound t"),
            "{err}"
        );
    }

    #[test]
    fn cif_xhttp_h3_rejected_including_splithttp_alias() {
        // xhttp + h3 ALPN → 拒绝（h3 走 QUIC，无 TCP accept 层）。
        let ss = cif_filter_stream(Some("xhttp"), &["h3"]);
        assert!(check_inbound_filter("vless", "t", &ss, "p").is_err());
        // splithttp 归一 xhttp 后同样识别 h3。
        let ss = cif_filter_stream(Some("splithttp"), &["h3"]);
        assert!(check_inbound_filter("vless", "t", &ss, "p").is_err());
        // xhttp 但 ALPN 非 h3（如 h2）→ 放行。
        let ss = cif_filter_stream(Some("xhttp"), &["h2"]);
        assert!(check_inbound_filter("vless", "t", &ss, "p").is_ok());
    }
}

#[cfg(test)]
mod check_stream_gap_tests {
    use super::*;

    fn cs_stream(network: Option<&str>, security: Option<&str>) -> config::StreamSettings {
        config::StreamSettings {
            network: network.map(str::to_string),
            security: security.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn cs_http_and_h2_transport_removed() {
        for net in ["http", "h2"] {
            let err = check_stream("in", "p", &cs_stream(Some(net), None)).unwrap_err();
            assert!(err.starts_with("p >"), "{err}");
            assert!(err.contains("HTTP transport"), "{net}: {err}");
            assert!(err.contains("removed"), "{net}: {err}");
        }
    }

    #[test]
    fn cs_quic_transport_removed() {
        let err = check_stream("in", "p", &cs_stream(Some("quic"), None)).unwrap_err();
        assert!(err.contains("QUIC transport"), "{err}");
        assert!(err.contains("removed"), "{err}");
    }

    #[test]
    fn cs_xtls_removed_and_unknown_security() {
        let err = check_stream("in", "p", &cs_stream(Some("tcp"), Some("xtls"))).unwrap_err();
        assert!(err.contains("Legacy XTLS"), "{err}");
        let err = check_stream("in", "p", &cs_stream(Some("tcp"), Some("bogus"))).unwrap_err();
        assert!(err.contains("Unknown security \"bogus\""), "{err}");
    }

    #[test]
    fn cs_reality_transport_and_empty_settings() {
        // ws 不在 REALITY 支持列表（RAW/XHTTP/gRPC）。
        let err = check_stream("in", "p", &cs_stream(Some("ws"), Some("reality"))).unwrap_err();
        assert!(
            err.contains("REALITY only supports RAW, XHTTP and gRPC"),
            "{err}"
        );
        // tcp 支持但缺 realitySettings。
        let err = check_stream("in", "p", &cs_stream(Some("tcp"), Some("reality"))).unwrap_err();
        assert!(err.contains("Empty \"realitySettings\""), "{err}");
    }

    #[test]
    fn cs_reality_transport_alias_normalization() {
        // raw 归一 tcp、splithttp 归一 xhttp，均通过传输白名单，落到空 realitySettings。
        for net in ["raw", "splithttp"] {
            let err = check_stream("in", "p", &cs_stream(Some(net), Some("reality"))).unwrap_err();
            assert!(err.contains("Empty \"realitySettings\""), "{net}: {err}");
        }
        // mkcp 归一 mkcp，不在白名单 → 传输错误。
        let err = check_stream("in", "p", &cs_stream(Some("mkcp"), Some("reality"))).unwrap_err();
        assert!(
            err.contains("REALITY only supports RAW, XHTTP and gRPC"),
            "{err}"
        );
    }

    #[test]
    fn cs_plain_security_passes_without_optional_blocks() {
        for sec in [None, Some(""), Some("none"), Some("tls")] {
            assert!(
                check_stream("in", "p", &cs_stream(Some("tcp"), sec)).is_ok(),
                "sec={sec:?}"
            );
        }
        // 缺省 network 视为 tcp；security 缺省为空。
        assert!(check_stream("in", "p", &cs_stream(None, None)).is_ok());
    }

    #[test]
    fn cs_security_case_insensitive() {
        // REALITY 大写也能命中分派（先过传输白名单，再落到空 settings）。
        let err = check_stream("in", "p", &cs_stream(Some("tcp"), Some("REALITY"))).unwrap_err();
        assert!(err.contains("Empty \"realitySettings\""), "{err}");
    }
}

#[cfg(test)]
mod listen_addr_tests {
    use super::*;

    /// 官方 `infra/conf/xray.go`：绝对路径 / `@` 开头才算 Unix Domain Socket。
    #[test]
    fn listen_addr_uds_detection() {
        assert!(listen_is_unix_socket_addr(Some("/nonexist/dir/x.sock")));
        assert!(listen_is_unix_socket_addr(Some("@abstract")));
        assert!(!listen_is_unix_socket_addr(Some("127.0.0.1")));
        assert!(!listen_is_unix_socket_addr(Some("::1")));
        assert!(!listen_is_unix_socket_addr(Some("localhost")));
        assert!(!listen_is_unix_socket_addr(Some("example.com")));
        assert!(!listen_is_unix_socket_addr(None));
    }
}
