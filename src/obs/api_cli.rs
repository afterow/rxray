//! `xray api <command>` 的 CLI 复刻：参数解析、gRPC 调用与输出格式全部对照官方
//! `main/commands/all/api`。服务端（rxray 的 `api::serve`）在 `api.rs` 里实现。

use std::collections::HashMap;

use bytes::Bytes;
use serde_json::{json, Value};

use crate::pbjson::{encode_message, to_json_string};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Str,
    Bool,
    Int,
}

struct Flags {
    vals: HashMap<&'static str, String>,
    pos: Vec<String>,
}

impl Flags {
    fn parse(args: &[String], defs: &[(&'static str, Kind)]) -> Result<Flags, String> {
        let mut vals: HashMap<&'static str, String> = HashMap::new();
        let mut pos: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                pos.extend(args[i + 1..].iter().cloned());
                break;
            }
            // Go flag：`-name` 与 `--name` 等价，`-name=value` 也支持。
            let body = a.trim_start_matches('-');
            if body.is_empty() || !a.starts_with('-') {
                // Go flag：遇到第一个非 flag 参数即停止解析，其余全部进 Args()。
                pos.extend(args[i..].iter().cloned());
                break;
            }
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let (canon, kind) = match defs.iter().find(|(n, _)| *n == name) {
                Some((n, k)) => (*n, *k),
                None => return Err(format!("flag provided but not defined: -{name}")),
            };
            match kind {
                Kind::Bool => {
                    let v = match inline {
                        None => "true".to_string(),
                        Some(v) => {
                            if v == "true" || v == "false" {
                                v
                            } else {
                                return Err(format!(
                                    "invalid boolean value \"{v}\" for -{name}: parse error"
                                ));
                            }
                        }
                    };
                    vals.insert(canon, v);
                }
                Kind::Str | Kind::Int => {
                    let v = match inline {
                        Some(v) => v,
                        None => {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => return Err(format!("flag needs an argument: -{name}")),
                            }
                        }
                    };
                    vals.insert(canon, v);
                }
            }
            i += 1;
        }
        Ok(Flags { vals, pos })
    }

    fn str(&self, name: &str) -> String {
        self.vals.get(name).cloned().unwrap_or_default()
    }

    fn boolean(&self, name: &str) -> bool {
        self.vals.get(name).map(|v| v == "true").unwrap_or(false)
    }

    fn int(&self, name: &str, default: i64) -> i64 {
        match self.vals.get(name) {
            Some(v) => v.parse::<i64>().unwrap_or(default),
            None => default,
        }
    }
}

/// 通用 flags（`shared.go` 的 `setSharedFlags`）。
fn shared_defs(extra: &[(&'static str, Kind)]) -> Vec<(&'static str, Kind)> {
    let mut defs = vec![
        ("s", Kind::Str),
        ("server", Kind::Str),
        ("t", Kind::Int),
        ("timeout", Kind::Int),
        ("json", Kind::Bool),
    ];
    defs.extend_from_slice(extra);
    defs
}

fn server_of(f: &Flags) -> String {
    let s = f.str("server");
    if s.is_empty() {
        let s = f.str("s");
        if s.is_empty() {
            "127.0.0.1:8080".to_string()
        } else {
            s
        }
    } else {
        s
    }
}

fn timeout_of(f: &Flags) -> u64 {
    let mut t = f.int("timeout", 3);
    if !f.vals.contains_key("timeout") {
        t = f.int("t", 3);
    }
    if t < 0 {
        t = 0;
    }
    t as u64
}

/// gRPC 状态码名字（grpc-go 的 `codes.Code.String()`）。
fn code_name(code: u32) -> &'static str {
    match code {
        0 => "OK",
        1 => "Canceled",
        2 => "Unknown",
        3 => "InvalidArgument",
        4 => "DeadlineExceeded",
        5 => "NotFound",
        6 => "AlreadyExists",
        7 => "PermissionDenied",
        8 => "ResourceExhausted",
        9 => "FailedPrecondition",
        10 => "Aborted",
        11 => "OutOfRange",
        12 => "Unimplemented",
        13 => "Internal",
        14 => "Unavailable",
        15 => "DataLoss",
        16 => "Unauthenticated",
        _ => "Unknown",
    }
}

fn rpc_error(code: u32, message: &str) -> String {
    format!("rpc error: code = {} desc = {}", code_name(code), message)
}

/// 一次 unary gRPC 调用：返回 (grpc-status, grpc-message, 响应体)。
async fn invoke(
    server: &str,
    timeout: u64,
    path: &str,
    payload: &[u8],
) -> Result<(u32, String, Vec<u8>), String> {
    let dial = tokio::time::timeout(
        std::time::Duration::from_secs(timeout.max(1)),
        tokio::net::TcpStream::connect(server),
    )
    .await;
    let stream = match dial {
        Ok(Ok(s)) => s,
        _ => return Err(format!("failed to dial {server}")),
    };
    let (mut h2, conn) = h2::client::handshake(stream)
        .await
        .map_err(|_| format!("failed to dial {server}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{server}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|_| format!("failed to dial {server}"))?;
    let (resp, mut send) = h2
        .send_request(req, false)
        .map_err(|_| format!("failed to dial {server}"))?;
    let mut frame = Vec::with_capacity(payload.len() + 5);
    frame.push(0u8);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    send.send_data(Bytes::from(frame), true)
        .map_err(|_| format!("failed to dial {server}"))?;
    let resp = resp.await.map_err(|_| format!("failed to dial {server}"))?;
    let headers = resp.headers().clone();
    let mut recv = resp.into_body();

    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        let _ = recv.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(chunk.as_ref());
    }
    let trailers = recv.trailers().await.ok().flatten();
    let get = |name: &str| -> String {
        let from_trailers = trailers
            .as_ref()
            .and_then(|t| t.get(name))
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        from_trailers
            .or_else(|| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default()
    };
    let status = get("grpc-status");
    let code = status.parse::<u32>().unwrap_or(0);
    let message = percent_decode(&get("grpc-message"));
    // 去掉 gRPC 的 5 字节长度前缀（单条消息）。
    let resp_body = if body.len() >= 5 {
        body[5..].to_vec()
    } else {
        Vec::new()
    };
    Ok((code, message, resp_body))
}

fn percent_decode(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// 构造请求消息：`fields` 是 (json 字段名, 值)。
fn msg(type_name: &str, fields: &[(&str, Value)]) -> Result<Vec<u8>, String> {
    let mut obj = serde_json::Map::new();
    for (k, v) in fields {
        // 官方 proto3 JSON 语义：零值不编码（bool false / string "" / 0）。
        let skip = match v {
            Value::Bool(b) => !*b,
            Value::String(s) => s.is_empty(),
            Value::Number(n) => n.as_i64() == Some(0) || n.as_u64() == Some(0),
            Value::Object(m) => m.is_empty(),
            _ => false,
        };
        if skip {
            continue;
        }
        obj.insert((*k).to_string(), v.clone());
    }
    encode_message(type_name, &Value::Object(obj))
}

/// 打印响应（官方 `showJSONResponse`：`creflect.MarshalToJson(m, true)` + println）。
fn show(resp_type: &str, body: &[u8]) -> String {
    match crate::pbjson::dump_message_for_api(resp_type, body) {
        Some(v) => to_json_string(&v),
        None => String::new(),
    }
}

/// 单次调用 + 输出；错误按命令文案包装。
/// 官方 `dialAPIServer`（`grpc.WithBlock`）在「打印 adding:」与逐条 RPC **之前**
/// 就建立连接，失败直接 `base.Fatalf("failed to dial %s", addr)`。这里用一次
/// 阻塞 TCP 连接复刻同一条顺序与文案。
fn check_api_reachable(server: &str) -> Result<(), String> {
    let addr = if server.contains("://") {
        server
            .rsplit_once("://")
            .map(|(_, a)| a.to_string())
            .unwrap_or_else(|| server.to_string())
    } else {
        server.to_string()
    };
    match std::net::TcpStream::connect_timeout(
        &addr
            .parse()
            .map_err(|_| format!("failed to dial {server}"))?,
        std::time::Duration::from_secs(2),
    ) {
        Ok(_) => Ok(()),
        Err(_) => Err(format!("failed to dial {server}")),
    }
}

async fn call_and_show(
    server: &str,
    timeout: u64,
    path: &str,
    req: Vec<u8>,
    resp_type: &str,
    err_ctx: &str,
) -> Result<String, String> {
    let (code, message, body) = invoke(server, timeout, path, &req).await?;
    if code != 0 {
        return Err(format!("{err_ctx}: {}", rpc_error(code, &message)));
    }
    Ok(show(resp_type, &body))
}

const SVC_LOG: &str = "/xray.app.log.command.LoggerService";
const SVC_STATS: &str = "/xray.app.stats.command.StatsService";
const SVC_PROXY: &str = "/xray.app.proxyman.command.HandlerService";
const SVC_ROUTER: &str = "/xray.app.router.command.RoutingService";

/// api 命令失败：`code` 对应官方 `base.Fatalf`(1) 与 flag 解析失败(2)。
pub struct ApiFail {
    pub text: String,
    pub code: i32,
}

impl From<String> for ApiFail {
    fn from(text: String) -> Self {
        ApiFail { text, code: 1 }
    }
}

fn is_flag_error(text: &str) -> bool {
    text.starts_with("flag provided but not defined:")
        || text.starts_with("invalid boolean value")
        || text.starts_with("flag needs an argument")
}

fn usage_line(method: &str) -> String {
    crate::cmdhelp_api::api_help(&[method.to_string()])
        .and_then(|t| t.lines().next())
        .unwrap_or("")
        .to_string()
}

/// `xray api <command> [args]` 入口；返回 Ok 时已经打印完所有输出。
pub async fn run(args: &[String]) -> Result<(), ApiFail> {
    let Some(method) = args.first() else {
        // 官方 `base.Command`：没有子命令时打印帮助并以 2 退出。
        print!("{}", crate::cmdhelp_api::api_help(&[]).unwrap_or_default());
        return Err(ApiFail {
            text: String::new(),
            code: 2,
        });
    };
    let rest = &args[1..];
    let result: Result<(), String> = match method.as_str() {
        "restartlogger" => restart_logger(rest).await,
        "stats" => get_stats(rest).await,
        "statsquery" => query_stats(rest).await,
        "statssys" => sys_stats(rest).await,
        "bi" => balancer_info(rest).await,
        "bo" => balancer_override(rest).await,
        "lsi" => list_inbounds(rest).await,
        "lso" => list_outbounds(rest).await,
        "inbounduser" => inbound_user(rest).await,
        "inboundusercount" => inbound_user_count(rest).await,
        "lsrules" => list_rules(rest).await,
        "statsonline" => stats_online(rest).await,
        "statsonlineiplist" => stats_online_ip_list(rest).await,
        "statsgetallonlineusers" => get_all_online_users(rest).await,
        "adi" => add_inbounds(rest).await,
        "ado" => add_outbounds(rest).await,
        "rmi" => remove_inbounds(rest).await,
        "rmo" => remove_outbounds(rest).await,
        "adu" => add_inbound_users(rest).await,
        "rmu" => remove_inbound_users(rest).await,
        "adrules" => add_rules(rest).await,
        "rmrules" => remove_rules(rest).await,
        "sib" => source_ip_block(rest).await,
        other => {
            // 官方 base.Command：未知子命令 → 两行提示 + exit 2。
            eprintln!("xray api {other}: unknown command");
            eprintln!("Run 'xray help api' for usage.");
            return Err(ApiFail {
                text: String::new(),
                code: 2,
            });
        }
    };
    result.map_err(|text| {
        if is_flag_error(&text) {
            let usage = usage_line(method);
            ApiFail {
                text: if usage.is_empty() {
                    format!("{text}\nRun 'xray help api {method}' for details.")
                } else {
                    format!("{text}\n{usage}\nRun 'xray help api {method}' for details.")
                },
                code: 2,
            }
        } else {
            ApiFail { text, code: 1 }
        }
    })
}

async fn restart_logger(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg("xray.app.log.command.RestartLoggerRequest", &[])?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_LOG}/RestartLogger"),
        req,
        "xray.app.log.command.RestartLoggerResponse",
        "failed to restart logger",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn get_stats(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(
        args,
        &shared_defs(&[("name", Kind::Str), ("reset", Kind::Bool)]),
    )?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg(
        "xray.app.stats.command.GetStatsRequest",
        &[
            ("name", json!(f.str("name"))),
            ("reset", json!(f.boolean("reset"))),
        ],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_STATS}/GetStats"),
        req,
        "xray.app.stats.command.GetStatsResponse",
        "failed to get stats",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn query_stats(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(
        args,
        &shared_defs(&[("pattern", Kind::Str), ("reset", Kind::Bool)]),
    )?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg(
        "xray.app.stats.command.QueryStatsRequest",
        &[
            ("pattern", json!(f.str("pattern"))),
            ("reset", json!(f.boolean("reset"))),
        ],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_STATS}/QueryStats"),
        req,
        "xray.app.stats.command.QueryStatsResponse",
        "failed to query stats",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn sys_stats(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg("xray.app.stats.command.SysStatsRequest", &[])?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_STATS}/GetSysStats"),
        req,
        "xray.app.stats.command.SysStatsResponse",
        "failed to get sys stats",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn stats_online(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[("email", Kind::Str)]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let email = f.str("email");
    let req = msg(
        "xray.app.stats.command.GetStatsRequest",
        &[("name", json!(format!("user>>>{email}>>>online")))],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_STATS}/GetStatsOnline"),
        req,
        "xray.app.stats.command.GetStatsResponse",
        "failed to get stats",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn stats_online_ip_list(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(
        args,
        &shared_defs(&[
            ("email", Kind::Str),
            ("all", Kind::Bool),
            ("include-traffic", Kind::Bool),
            ("reset", Kind::Bool),
        ]),
    )?;
    let all = f.boolean("all");
    let email = f.str("email");
    if all && !email.is_empty() {
        return Err("-all and -email are mutually exclusive".to_string());
    }
    if !all && email.is_empty() {
        return Err("either -all or -email must be specified".to_string());
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    if all {
        let req = msg(
            "xray.app.stats.command.GetUsersStatsRequest",
            &[
                ("includeTraffic", json!(f.boolean("include-traffic"))),
                ("reset", json!(f.boolean("reset"))),
            ],
        )?;
        let out = call_and_show(
            &server,
            timeout,
            &format!("{SVC_STATS}/GetUsersStats"),
            req,
            "xray.app.stats.command.GetUsersStatsResponse",
            "failed to get stats",
        )
        .await?;
        println!("{out}\n");
        return Ok(());
    }
    let req = msg(
        "xray.app.stats.command.GetStatsRequest",
        &[("name", json!(format!("user>>>{email}>>>online")))],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_STATS}/GetStatsOnlineIpList"),
        req,
        "xray.app.stats.command.GetStatsOnlineIpListResponse",
        "failed to get stats",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn get_all_online_users(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg("xray.app.stats.command.GetAllOnlineUsersRequest", &[])?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_STATS}/GetAllOnlineUsers"),
        req,
        "xray.app.stats.command.GetAllOnlineUsersResponse",
        "failed to get stats",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn list_inbounds(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[("isOnlyTags", Kind::Str)]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let is_only_tags = f.str("isOnlyTags") == "true";
    let req = msg(
        "xray.app.proxyman.command.ListInboundsRequest",
        &[("isOnlyTags", json!(is_only_tags))],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_PROXY}/ListInbounds"),
        req,
        "xray.app.proxyman.command.ListInboundsResponse",
        "failed to list inbounds",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn list_outbounds(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg("xray.app.proxyman.command.ListOutboundsRequest", &[])?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_PROXY}/ListOutbounds"),
        req,
        "xray.app.proxyman.command.ListOutboundsResponse",
        "failed to list outbounds",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn inbound_user(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(
        args,
        &shared_defs(&[("tag", Kind::Str), ("email", Kind::Str)]),
    )?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg(
        "xray.app.proxyman.command.GetInboundUserRequest",
        &[
            ("tag", json!(f.str("tag"))),
            ("email", json!(f.str("email"))),
        ],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_PROXY}/GetInboundUsers"),
        req,
        "xray.app.proxyman.command.GetInboundUserResponse",
        "failed to get inbound user",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn inbound_user_count(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[("tag", Kind::Str)]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg(
        "xray.app.proxyman.command.GetInboundUserRequest",
        &[("tag", json!(f.str("tag")))],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_PROXY}/GetInboundUsersCount"),
        req,
        "xray.app.proxyman.command.GetInboundUsersCountResponse",
        "failed to get inbound user count",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn list_rules(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg("xray.app.router.command.ListRuleRequest", &[])?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_ROUTER}/ListRule"),
        req,
        "xray.app.router.command.ListRuleResponse",
        "failed to list rules",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}

async fn balancer_info(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let mut tags = f.pos.clone();
    if tags.is_empty() {
        println!("set balancer tag");
        tags.push(String::new());
    }
    for tag in tags {
        let req = msg(
            "xray.app.router.command.GetBalancerInfoRequest",
            &[("tag", json!(tag))],
        )?;
        let out = call_and_show(
            &server,
            timeout,
            &format!("{SVC_ROUTER}/GetBalancerInfo"),
            req,
            "xray.app.router.command.GetBalancerInfoResponse",
            "failed to get health information",
        )
        .await?;
        if f.boolean("json") {
            println!("{out}\n");
        } else if let Ok(v) = serde_json::from_str::<Value>(&out) {
            show_balancer_info(&v);
        }
    }
    Ok(())
}

/// 官方 `showBalancerInfo`：两段缩进表格。
fn show_balancer_info(v: &Value) {
    let mut sb = String::new();
    let balancer = v.get("balancer").cloned().unwrap_or(Value::Null);
    // 官方按 `b.Override != nil` 判断：空目标也会打印一行空白。
    if let Some(ov) = balancer.get("override") {
        sb.push_str("  - Selecting Override:\n");
        let target = ov.get("target").and_then(|t| t.as_str()).unwrap_or("");
        write_row(&mut sb, 4, 1, &[target], &[]);
    }
    sb.push_str("  - Selects:\n");
    if let Some(tags) = balancer
        .get("principleTarget")
        .and_then(|p| p.get("tag"))
        .and_then(|t| t.as_array())
    {
        for (i, tag) in tags.iter().enumerate() {
            let s = tag.as_str().unwrap_or("");
            write_row(&mut sb, 4, i + 1, &[s], &[]);
        }
    }
    print!("{sb}");
}

fn write_row(sb: &mut String, indent: usize, index: usize, values: &[&str], formats: &[String]) {
    if index == 0 {
        sb.push_str(&" ".repeat(indent + 4));
    } else {
        sb.push_str(&format!("{}{:<4}", " ".repeat(indent), index));
    }
    for (i, v) in values.iter().enumerate() {
        let format = formats
            .get(i)
            .cloned()
            .unwrap_or_else(|| "%-14s".to_string());
        let width: usize = format
            .trim_start_matches("%-")
            .trim_end_matches('s')
            .parse()
            .unwrap_or(14);
        sb.push_str(&format!("{v:<width$}"));
    }
    sb.push('\n');
}

async fn balancer_override(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(
        args,
        &shared_defs(&[
            ("b", Kind::Str),
            ("balancer", Kind::Str),
            ("r", Kind::Bool),
            ("remove", Kind::Bool),
        ]),
    )?;
    let mut balancer = f.str("balancer");
    if balancer.is_empty() {
        balancer = f.str("b");
    }
    if balancer.is_empty() {
        return Err("balancer tag not specified".to_string());
    }
    let remove = f.boolean("remove") || f.boolean("r");
    let target = if remove {
        String::new()
    } else {
        f.pos.first().cloned().unwrap_or_default()
    };
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let req = msg(
        "xray.app.router.command.OverrideBalancerTargetRequest",
        &[("balancerTag", json!(balancer)), ("target", json!(target))],
    )?;
    let (code, message, _) = invoke(
        &server,
        timeout,
        &format!("{SVC_ROUTER}/OverrideBalancerTarget"),
        &req,
    )
    .await?;
    if code != 0 {
        return Err(format!(
            "failed to perform balancer health checks: {}",
            rpc_error(code, &message)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- 写命令

/// `loadArg`：http(s) 远程、`stdin:` 或本地文件。
fn load_arg(arg: &str) -> Result<Vec<u8>, String> {
    if arg.starts_with("http://") || arg.starts_with("https://") {
        return crate::configfetch::fetch_api_arg(arg)
            .map_err(|e| format!("failed to load {arg}: {e}"));
    }
    crate::pbjson::read_input(arg).map_err(|e| {
        let e = e
            .strip_prefix("failed to load config: ")
            .unwrap_or(&e)
            .to_string();
        format!("failed to load {arg}: {e}")
    })
}

/// 只取配置里的 inbound/outbound 段（官方 `serial.DecodeJSONConfig` 的等价）。
fn decode_section(bytes: &[u8], key: &str, arg: &str) -> Result<Vec<Value>, String> {
    let v: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("failed to decode {arg}: {e}"))?;
    Ok(v.get(key)
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default())
}

async fn add_inbounds(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let mut files = f.pos.clone();
    if files.is_empty() {
        println!("reading from stdin:");
        files.push("stdin:".to_string());
    }
    let mut ins: Vec<Value> = Vec::new();
    for arg in &files {
        let bytes = load_arg(arg)?;
        ins.extend(decode_section(&bytes, "inbounds", arg)?);
    }
    if ins.is_empty() {
        return Err("no valid inbound found".to_string());
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    check_api_reachable(&server)?;
    for inbound in ins {
        let tag = inbound
            .get("tag")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();
        println!("adding: {tag}");
        let protocol = inbound
            .get("protocol")
            .and_then(|p| p.as_str())
            .unwrap_or("")
            .to_string();
        let built = crate::confpb::build_inbound_for_api(&inbound).map_err(|e| {
            format!(
                "failed to build conf: {}",
                crate::confpb::inbound_build_error(&protocol, &e)
            )
        })?;
        let req = msg(
            "xray.app.proxyman.command.AddInboundRequest",
            &[("inbound", built)],
        )?;
        let out = call_and_show(
            &server,
            timeout,
            &format!("{SVC_PROXY}/AddInbound"),
            req,
            "xray.app.proxyman.command.AddInboundResponse",
            "failed to add inbound",
        )
        .await?;
        println!("{out}\n");
    }
    Ok(())
}

async fn add_outbounds(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let mut files = f.pos.clone();
    if files.is_empty() {
        println!("Reading from STDIN");
        files.push("stdin:".to_string());
    }
    let mut outs: Vec<Value> = Vec::new();
    for arg in &files {
        let bytes = load_arg(arg)?;
        outs.extend(decode_section(&bytes, "outbounds", arg)?);
    }
    if outs.is_empty() {
        return Err("no valid outbound found".to_string());
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    check_api_reachable(&server)?;
    for outbound in outs {
        let tag = outbound
            .get("tag")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();
        println!("adding: {tag}");
        let built = crate::confpb::build_outbound_for_api(&outbound)
            .map_err(|e| format!("failed to build conf: {e}"))?;
        let req = msg(
            "xray.app.proxyman.command.AddOutboundRequest",
            &[("outbound", built)],
        )?;
        let out = call_and_show(
            &server,
            timeout,
            &format!("{SVC_PROXY}/AddOutbound"),
            req,
            "xray.app.proxyman.command.AddOutboundResponse",
            "failed to add outbound",
        )
        .await?;
        println!("{out}\n");
    }
    Ok(())
}

async fn remove_inbounds(args: &[String]) -> Result<(), String> {
    remove_side(args, true).await
}

async fn remove_outbounds(args: &[String]) -> Result<(), String> {
    remove_side(args, false).await
}

async fn remove_side(args: &[String], inbound: bool) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let mut files = f.pos.clone();
    if files.is_empty() {
        println!("reading from stdin:");
        files.push("stdin:".to_string());
    }
    let mut tags: Vec<String> = Vec::new();
    for arg in &files {
        match load_arg(arg) {
            Ok(bytes) => {
                let key = if inbound { "inbounds" } else { "outbounds" };
                for item in decode_section(&bytes, key, arg)? {
                    tags.push(
                        item.get("tag")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                    );
                }
            }
            Err(_) => tags.push(arg.clone()),
        }
    }
    if tags.is_empty() {
        return Err(if inbound {
            "no inbound to remove".to_string()
        } else {
            "no outbound to remove".to_string()
        });
    }
    if inbound {
        // 官方用 %v 打印切片：`[a b]`，不带引号。
        println!("removing inbounds: [{}]", tags.join(" "));
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    for tag in tags {
        println!("removing: {tag}");
        let (path, req_type, resp_type, err_ctx) = if inbound {
            (
                format!("{SVC_PROXY}/RemoveInbound"),
                "xray.app.proxyman.command.RemoveInboundRequest",
                "xray.app.proxyman.command.RemoveInboundResponse",
                "failed to remove inbound",
            )
        } else {
            (
                format!("{SVC_PROXY}/RemoveOutbound"),
                "xray.app.proxyman.command.RemoveOutboundRequest",
                "xray.app.proxyman.command.RemoveOutboundResponse",
                "failed to remove outbound",
            )
        };
        let req = msg(req_type, &[("tag", json!(tag))])?;
        let out = call_and_show(&server, timeout, &path, req, resp_type, err_ctx).await?;
        println!("{out}\n");
    }
    Ok(())
}

async fn add_inbound_users(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let mut files = f.pos.clone();
    if files.is_empty() {
        files.push("stdin:".to_string());
    }
    let mut inbs: Vec<Value> = Vec::new();
    for arg in &files {
        let bytes = load_arg(arg)?;
        inbs.extend(decode_section(&bytes, "inbounds", arg)?);
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let mut success = 0usize;
    for inb in inbs {
        success += inbound_user_action(&server, timeout, &inb, true).await;
    }
    println!("Added {success} user(s) in total.");
    Ok(())
}

async fn remove_inbound_users(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[("tag", Kind::Str)]))?;
    let tag = f.str("tag");
    if tag.is_empty() {
        return Err("inbound tag not specified".to_string());
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    let mut success = 0usize;
    for email in &f.pos {
        println!("remove user: {email}");
        let op = build_user_operation(false, "", "", email)?;
        let req = alter_inbound_request(&tag, op)?;
        match call_alter(&server, timeout, req).await {
            Ok(()) => success += 1,
            Err(e) => println!("{e}"),
        }
    }
    println!("Removed {success} user(s) in total.");
    Ok(())
}

fn build_user_operation(
    add: bool,
    user_email: &str,
    _account: &str,
    remove_email: &str,
) -> Result<Value, String> {
    let _ = user_email;
    if add {
        Err("internal: add user operation is built from protocol account".to_string())
    } else {
        Ok(json!({
            "_TypedMessage_": "xray.app.proxyman.command.RemoveUserOperation",
            "email": remove_email,
        }))
    }
}

fn alter_inbound_request(tag: &str, operation: Value) -> Result<Vec<u8>, String> {
    msg(
        "xray.app.proxyman.command.AlterInboundRequest",
        &[("tag", json!(tag)), ("operation", operation)],
    )
}

async fn call_alter(server: &str, timeout: u64, req: Vec<u8>) -> Result<(), String> {
    let (code, message, _) =
        invoke(server, timeout, &format!("{SVC_PROXY}/AlterInbound"), &req).await?;
    if code != 0 {
        return Err(rpc_error(code, &message));
    }
    Ok(())
}

/// 官方 `executeInboundUserAction`：只有带 email 的用户会被下发。
async fn inbound_user_action(server: &str, timeout: u64, inb: &Value, add: bool) -> usize {
    let tag = inb.get("tag").and_then(|t| t.as_str()).unwrap_or("");
    if tag.is_empty() {
        return 0;
    }
    println!("processing inbound: {tag}");
    let built = match crate::confpb::build_inbound_for_api(inb) {
        Ok(v) => v,
        Err(e) => {
            // 官方 adu 走 infra/conf 的 InboundDetour 构建：早期错误只带 infra/conf，
            // 进到协议构建后是 `infra/conf: failed to build inbound handler for protocol X > ...`。
            let e = if e.starts_with("Listen on AnyIP") {
                format!("infra/conf: {e}")
            } else {
                let proto = inb.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
                format!(
                    "infra/conf: failed to build inbound handler for protocol {proto} > infra/conf: {e}"
                )
            };
            println!("failed to build config: {e}");
            return 0;
        }
    };
    let _ = add;
    let users = match crate::confpb::inbound_users_for_api(&built) {
        Some(u) => u,
        None => {
            println!("unsupported inbound type");
            return 0;
        }
    };
    let mut success = 0usize;
    for user in users {
        let email = user.get("email").and_then(|e| e.as_str()).unwrap_or("");
        if email.is_empty() {
            continue;
        }
        println!("add user: {email}");
        let req = match msg(
            "xray.app.proxyman.command.AlterInboundRequest",
            &[
                ("tag", json!(tag)),
                (
                    "operation",
                    json!({
                        "_TypedMessage_": "xray.app.proxyman.command.AddUserOperation",
                        "user": user,
                    }),
                ),
            ],
        ) {
            Ok(r) => r,
            Err(e) => {
                println!("{e}");
                continue;
            }
        };
        match call_alter(server, timeout, req).await {
            Ok(()) => {
                println!("result: ok");
                success += 1;
            }
            Err(e) => println!("{e}"),
        }
    }
    success
}

async fn add_rules(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[("append", Kind::Bool)]))?;
    let mut files = f.pos.clone();
    if files.is_empty() {
        println!("reading from stdin:");
        files.push("stdin:".to_string());
    }
    let mut should_append = f.boolean("append");
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    for arg in &files {
        let bytes = load_arg(arg)?;
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("failed to decode {arg}: {e}"))?;
        let routing = match v.get("routing") {
            Some(r) => r,
            None => {
                return Err(
                    "failed to add routing rule: config did not have \"routing\" field".to_string(),
                )
            }
        };
        let built = crate::confpb::build_router_typed_for_api(routing)
            .map_err(|e| format!("failed to build conf: {e}"))?;
        let req = msg(
            "xray.app.router.command.AddRuleRequest",
            &[("config", built), ("shouldAppend", json!(should_append))],
        )?;
        let out = call_and_show(
            &server,
            timeout,
            &format!("{SVC_ROUTER}/AddRule"),
            req,
            "xray.app.router.command.AddRuleResponse",
            "failed to perform AddRule",
        )
        .await?;
        should_append = true;
        println!("{out}\n");
    }
    Ok(())
}

async fn remove_rules(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &shared_defs(&[]))?;
    let mut tags = f.pos.clone();
    if tags.is_empty() {
        println!("reading from stdin:");
        tags.push("stdin:".to_string());
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));
    for tag in tags {
        let req = msg(
            "xray.app.router.command.RemoveRuleRequest",
            &[("ruleTag", json!(tag))],
        )?;
        let out = call_and_show(
            &server,
            timeout,
            &format!("{SVC_ROUTER}/RemoveRule"),
            req,
            "xray.app.router.command.RemoveRuleResponse",
            "failed to perform RemoveRule",
        )
        .await?;
        println!("{out}\n");
    }
    Ok(())
}

async fn source_ip_block(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(
        args,
        &shared_defs(&[
            ("inbound", Kind::Str),
            ("outbound", Kind::Str),
            ("ruletag", Kind::Str),
            ("reset", Kind::Bool),
        ]),
    )?;
    let inbound = f.str("inbound");
    let outbound = f.str("outbound");
    let ruletag = {
        let t = f.str("ruletag");
        if t.is_empty() {
            "sourceIpBlock".to_string()
        } else {
            t
        }
    };
    let mut ips = f.pos.clone();
    if ips.is_empty() {
        println!("reading from stdin:");
        ips = crate::pbjson::read_input("stdin:")
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
    }
    let (server, timeout) = (server_of(&f), timeout_of(&f));

    let mut rule = serde_json::Map::new();
    rule.insert("ruleTag".into(), json!(ruletag));
    rule.insert(
        "inboundTag".into(),
        if inbound.is_empty() {
            json!([])
        } else {
            json!([inbound])
        },
    );
    rule.insert("outboundTag".into(), json!(outbound));
    rule.insert("source".into(), json!(ips));
    let routing = json!({"rules": [Value::Object(rule)]});
    let built = crate::confpb::build_router_typed_for_api(&routing)
        .map_err(|e| format!("failed to build conf: {e}"))?;

    if f.boolean("reset") {
        let req = msg(
            "xray.app.router.command.RemoveRuleRequest",
            &[("ruleTag", json!(ruletag))],
        )?;
        let out = call_and_show(
            &server,
            timeout,
            &format!("{SVC_ROUTER}/RemoveRule"),
            req,
            "xray.app.router.command.RemoveRuleResponse",
            "failed to perform RemoveRule",
        )
        .await?;
        println!("{out}\n");
    }
    let req = msg(
        "xray.app.router.command.AddRuleRequest",
        &[("config", built), ("shouldAppend", json!(true))],
    )?;
    let out = call_and_show(
        &server,
        timeout,
        &format!("{SVC_ROUTER}/AddRule"),
        req,
        "xray.app.router.command.AddRuleResponse",
        "failed to perform AddRule",
    )
    .await?;
    println!("{out}\n");
    Ok(())
}
