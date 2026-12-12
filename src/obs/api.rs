//! 极简的 gRPC StatsService（手写 protobuf），让官方的
//! `xray api statsquery` 客户端能读到 rxray 的计数器。

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use serde_json::{json, Value};

fn varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn put_tagged(field: u8, wire: u8, out: &mut Vec<u8>) {
    varint(((field as u64) << 3) | wire as u64, out);
}

fn put_string(field: u8, s: &str, out: &mut Vec<u8>) {
    put_tagged(field, 2, out);
    varint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn put_u64(field: u8, v: u64, out: &mut Vec<u8>) {
    put_tagged(field, 0, out);
    varint(v, out);
}

fn put_bool(field: u8, v: bool, out: &mut Vec<u8>) {
    put_u64(field, v as u64, out);
}

fn read_varint(buf: &[u8], off: &mut usize) -> Option<u64> {
    let mut shift = 0u64;
    let mut out = 0u64;
    loop {
        let b = *buf.get(*off)?;
        *off += 1;
        out |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(out);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// 解析我们关心的两种请求消息：`{ string, bool }`。
fn decode_request(buf: &[u8]) -> (String, bool) {
    let mut off = 0usize;
    let mut name = String::new();
    let mut reset = false;
    while off < buf.len() {
        let Some(key) = read_varint(buf, &mut off) else {
            break;
        };
        let field = (key >> 3) as u8;
        let wire = (key & 7) as u8;
        match (field, wire) {
            (1, 2) => {
                let Some(len) = read_varint(buf, &mut off) else {
                    break;
                };
                let Some(slice) = buf.get(off..off + len as usize) else {
                    break;
                };
                name = String::from_utf8_lossy(slice).into_owned();
                off += len as usize;
            }
            (2, 0) => reset = read_varint(buf, &mut off).unwrap_or(0) != 0,
            (_, 0) => {
                read_varint(buf, &mut off);
            }
            (_, 2) => {
                let Some(len) = read_varint(buf, &mut off) else {
                    break;
                };
                off += len as usize;
            }
            (_, 5) => off += 4,
            (_, 1) => off += 8,
            _ => break,
        }
    }
    (name, reset)
}

fn stat_message(name: &str, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(1, name, &mut out);
    put_u64(2, value, &mut out);
    out
}

fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 5);
    out.push(0);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// 解析 `Stat` 消息：`{ string name = 1; int64 value = 2; }`。
fn decode_stat(buf: &[u8]) -> Option<(String, u64)> {
    let mut off = 0usize;
    let mut name = String::new();
    let mut value = 0u64;
    while off < buf.len() {
        let key = read_varint(buf, &mut off)?;
        let field = (key >> 3) as u8;
        match (field, (key & 7) as u8) {
            (1, 2) => {
                let len = read_varint(buf, &mut off)? as usize;
                let slice = buf.get(off..off + len)?;
                name = String::from_utf8_lossy(slice).into_owned();
                off += len;
            }
            (2, 0) => value = read_varint(buf, &mut off)?,
            (_, 0) => {
                read_varint(buf, &mut off)?;
            }
            (_, 2) => {
                let len = read_varint(buf, &mut off)? as usize;
                off += len;
            }
            (_, 5) => off += 4,
            (_, 1) => off += 8,
            _ => return None,
        }
    }
    Some((name, value))
}

/// 把 gRPC 响应体拆成 `(name, value)` 统计项。
fn decode_response(body: &[u8]) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 5 <= body.len() {
        let len = u32::from_be_bytes([body[off + 1], body[off + 2], body[off + 3], body[off + 4]])
            as usize;
        let Some(msg) = body.get(off + 5..off + 5 + len) else {
            break;
        };
        // QueryStats 把每一项包在字段 1（内嵌的 Stat）里。
        let mut inner = msg;
        if field_one_len(msg).is_some() {
            inner = msg;
        }
        let mut o = 0usize;
        while o < inner.len() {
            let Some(key) = read_varint(inner, &mut o) else {
                break;
            };
            if (key >> 3) as u8 == 1 && (key & 7) as u8 == 2 {
                let Some(l) = read_varint(inner, &mut o) else {
                    break;
                };
                let Some(stat) = inner.get(o..o + l as usize) else {
                    break;
                };
                if let Some(pair) = decode_stat(stat) {
                    out.push(pair);
                }
                o += l as usize;
            } else {
                break;
            }
        }
        off += 5 + len;
    }
    out
}

fn field_one_len(msg: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    let key = read_varint(msg, &mut off)?;
    if (key >> 3) as u8 == 1 && (key & 7) as u8 == 2 {
        let len = read_varint(msg, &mut off)? as usize;
        if off + len <= msg.len() {
            return Some(len);
        }
    }
    None
}

/// `xray api statsquery` / `xray api stats` —— 连接 gRPC StatsService，
/// 打印与官方 CLI 相同的 JSON 形状。
pub async fn cli(method: &str, server: &str, name: &str, reset: bool) -> Result<String, String> {
    let (path, payload) = match method {
        "statsquery" => {
            let mut msg = Vec::new();
            put_string(1, name, &mut msg);
            put_bool(2, reset, &mut msg);
            ("/xray.app.stats.command.StatsService/QueryStats", msg)
        }
        "stats" => {
            let mut msg = Vec::new();
            put_string(1, name, &mut msg);
            put_bool(2, reset, &mut msg);
            ("/xray.app.stats.command.StatsService/GetStats", msg)
        }
        other => return Err(format!("unsupported method: {other}")),
    };

    let stream = tokio::net::TcpStream::connect(server)
        .await
        .map_err(|e| format!("connect {server}: {e}"))?;
    let (mut h2, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = format!("http://{server}{path}");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| format!("request: {e}"))?;
    let (resp, mut send) = h2
        .send_request(req, false)
        .map_err(|e| format!("send: {e}"))?;
    send.send_data(Bytes::from(grpc_frame(&payload)), true)
        .map_err(|e| format!("send body: {e}"))?;
    let resp = resp.await.map_err(|e| format!("response: {e}"))?;
    let status = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("0");
    if status != "0" {
        return Err(format!("grpc-status {status}"));
    }
    let mut body = resp.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("read body: {e}"))?;
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|e| format!("release: {e}"))?;
        data.extend_from_slice(&chunk);
    }

    let rows = decode_response(&data);
    let json = if method == "stats" {
        let (n, v) = rows.first().cloned().unwrap_or((name.to_string(), 0));
        serde_json::json!({ "stat": { "name": n, "value": v } })
    } else {
        serde_json::json!({
            // proto3 JSON：默认值（0）不输出 `value`，官方 CLI 打印时也能看到
            // `{"name": "..."}` 这种只有名字的条目。
            "stat": rows
                .into_iter()
                .map(|(n, v)| {
                    if v == 0 {
                        serde_json::json!({"name": n})
                    } else {
                        serde_json::json!({"name": n, "value": v})
                    }
                })
                .collect::<Vec<_>>(),
        })
    };
    Ok(serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".to_string()))
}

/// 在 `listen` 上提供 StatsService（h2、无 TLS —— 与 xray 的 `api` 入站一致）。
/// 运行期可变的 api 快照：初始值由配置 pb 反解，写操作在此登记。
#[derive(Default, Clone)]
pub struct ApiData {
    pub inbounds: Vec<Value>,
    pub outbounds: Vec<Value>,
    pub rules: Vec<Value>,
    /// （balancer tag, selectors）
    pub balancers: Vec<(String, Vec<String>)>,
    pub overrides: std::collections::HashMap<String, String>,
}

/// `vless` 入站的运行期用户表（inbound tag → 表）。官方 `AddUserOperation` 直接改
/// validator，所以 `api adu` 加完用户当场能登录、`rmu` 删完当场失效；rxray 早先只改 API
/// 快照，监听循环用的还是启动时那份 `Vec`，于是 `adu` 看着成功、实际一点用没有。
static VLESS_USER_TABLES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, crate::proto::vless_server::UserTable>>,
> = std::sync::OnceLock::new();

fn vless_user_tables() -> &'static std::sync::Mutex<
    std::collections::HashMap<String, crate::proto::vless_server::UserTable>,
> {
    VLESS_USER_TABLES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// 入站起监听时登记自己的用户表（`run` / `adi` 两条路径都会走到）。
pub fn register_vless_user_table(tag: &str, table: crate::proto::vless_server::UserTable) {
    vless_user_tables()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tag.to_string(), table);
}

fn vless_user_table(tag: &str) -> Option<crate::proto::vless_server::UserTable> {
    vless_user_tables()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tag)
        .cloned()
}

/// 用户表所属协议：`inbounduser` 输出 account 时 vless 与 vmess 形状不同
/// （vmess 带 `securitySettings` 与 `testsEnabled`，typed 名也不同）。默认按 vless 处理。
static USER_TABLE_PROTOS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, bool>>,
> = std::sync::OnceLock::new();

pub fn register_user_table_proto(tag: &str, is_vmess: bool) {
    USER_TABLE_PROTOS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tag.to_string(), is_vmess);
}

fn user_table_is_vmess(tag: &str) -> bool {
    USER_TABLE_PROTOS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tag)
        .copied()
        .unwrap_or(false)
}

/// 官方 `SecurityConfig.GetSecurityType()`：`auto`/未知按硬件归一成具体算法
/// （有 AES-GCM 硬件加速用 AES128_GCM，否则 CHACHA20_POLY1305）。
pub(crate) fn vmess_security_type(raw: Option<&str>) -> &'static str {
    // 既认配置里的写法（`aes-128-gcm`），也认 proto 枚举名（`AES128_GCM`）：`adu` 附带的
    // 用户是配置文件形态，但 `AlterInbound` 的 account 里已经是枚举名。
    let normalized = raw.unwrap_or("").to_ascii_lowercase().replace('_', "-");
    match normalized.as_str() {
        "aes-128-gcm" | "aes128-gcm" => "AES128_GCM",
        "chacha20-poly1305" => "CHACHA20_POLY1305",
        _ => {
            // 官方 `HasAESGCMHardwareSupport`：x86_64 与 arm64 基本都带，其他架构按软实现走
            // CHACHA20。这里只区分架构，不再探 CPU flags（差异极小且无法在待测机验证）。
            if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
                "AES128_GCM"
            } else {
                "CHACHA20_POLY1305"
            }
        }
    }
}

/// `trojan` 入站的运行期用户表：官方 `trojan.Validator` 同样是 `UserManager`，
/// `api adu/rmu` 改完当场生效（批次 473）。
static TROJAN_USER_TABLES: std::sync::OnceLock<
    std::sync::Mutex<
        std::collections::HashMap<String, crate::proto::trojan_server::TrojanUserTable>,
    >,
> = std::sync::OnceLock::new();

fn trojan_user_tables() -> &'static std::sync::Mutex<
    std::collections::HashMap<String, crate::proto::trojan_server::TrojanUserTable>,
> {
    TROJAN_USER_TABLES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub fn register_trojan_user_table(tag: &str, table: crate::proto::trojan_server::TrojanUserTable) {
    trojan_user_tables()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tag.to_string(), table);
}

fn trojan_user_table(tag: &str) -> Option<crate::proto::trojan_server::TrojanUserTable> {
    trojan_user_tables()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tag)
        .cloned()
}

/// `shadowsocks` 入站的运行期用户表。官方 `MemoryValidator` 也是 `UserManager`，
/// `adu`/`rmu` 改完当场生效；`multi` 表示配置里写了 `clients`（ss-2022 多用户形态），
/// 单用户形态加用户会改变鉴权路径，所以直接拒绝而不是静默接受。
static SS_USER_TABLES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, crate::proto::shadowsocks::UserTable>>,
> = std::sync::OnceLock::new();

pub fn register_shadowsocks_user_table(tag: &str, table: crate::proto::shadowsocks::UserTable) {
    SS_USER_TABLES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tag.to_string(), table);
}

fn shadowsocks_user_table(tag: &str) -> Option<crate::proto::shadowsocks::UserTable> {
    SS_USER_TABLES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tag)
        .cloned()
}

/// 当前进程里真正接了运行期用户表的入站（官方 `proxy.UserManager` 的实现者）。
pub(crate) enum LiveTable {
    Vless(crate::proto::vless_server::UserTable),
    Trojan(crate::proto::trojan_server::TrojanUserTable),
    Shadowsocks(crate::proto::shadowsocks::UserTable),
}

pub(crate) fn live_user_table(tag: &str) -> Option<LiveTable> {
    if let Some(t) = vless_user_table(tag) {
        return Some(LiveTable::Vless(t));
    }
    if let Some(t) = trojan_user_table(tag) {
        return Some(LiveTable::Trojan(t));
    }
    shadowsocks_user_table(tag).map(LiveTable::Shadowsocks)
}

fn live_users_pb(tag: &str) -> Option<Vec<Value>> {
    vless_users_pb(tag)
        .or_else(|| trojan_users_pb(tag))
        .or_else(|| shadowsocks_users_pb(tag))
}

fn live_add_user(table: &LiveTable, user: &Value) -> Result<(), String> {
    match table {
        LiveTable::Vless(t) => apply_vless_add_user(t, user),
        LiveTable::Trojan(t) => apply_trojan_add_user(t, user),
        LiveTable::Shadowsocks(t) => apply_shadowsocks_add_user(t, user),
    }
}

fn live_remove_user(table: &LiveTable, email: &str) -> Result<(), String> {
    match table {
        LiveTable::Vless(t) => apply_vless_remove_user(t, email),
        LiveTable::Trojan(t) => apply_trojan_remove_user(t, email),
        LiveTable::Shadowsocks(t) => apply_shadowsocks_remove_user(t, email),
    }
}

pub struct ApiState {
    data: std::sync::Mutex<ApiData>,
    /// 运行期上下文：`api router test`（`RoutingService/TestRoute`）要真的走一遍
    /// 路由表（含 balancer 轮转），配置快照不够用。`run` 里 `Ctx` 建好后回填；
    /// 单独跑 `rxray api ...` 的 CLI 路径永远拿不到，此时按「没有路由信息」处理。
    ctx: std::sync::Mutex<Option<std::sync::Arc<crate::app::router::Ctx>>>,
    /// 运行期配置：`xray api adi` 起 vless/vmess/trojan 时要用它复制出站、路由等段。
    cfg: std::sync::Mutex<Option<std::sync::Arc<crate::config::Config>>>,
    /// `adi` 真正起的监听任务（tag → handles）：`rmi` 时 abort，端口才会真的空出来。
    dynamic: std::sync::Mutex<std::collections::HashMap<String, Vec<tokio::task::JoinHandle<()>>>>,
    /// api 入站比 `Ctx` 先开始服务（`run` 里 `Ctx` 建好才 `set_ctx`），启动瞬间打进来的
    /// `TestRoute` 会看到 `ctx == None`。`run` 路径在创建时就置 true，`TestRoute` 见
    /// 「该来但还没来」会短暂等一会儿；CLI 路径不置，仍是立即报「没有路由信息」。
    ctx_expected: std::sync::atomic::AtomicBool,
}

impl Default for ApiState {
    fn default() -> Self {
        ApiState {
            data: std::sync::Mutex::new(ApiData::default()),
            ctx: std::sync::Mutex::new(None),
            cfg: std::sync::Mutex::new(None),
            dynamic: std::sync::Mutex::new(std::collections::HashMap::new()),
            ctx_expected: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl ApiState {
    fn data(&self) -> std::sync::MutexGuard<'_, ApiData> {
        self.data.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 标记「这个实例最终会拿到 `Ctx`」（只有 `run` 路径会调）。
    pub fn mark_ctx_expected(&self) {
        self.ctx_expected
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn ctx_expected(&self) -> bool {
        self.ctx_expected.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `Ctx` 建好后回填（`run` 里只有一处）。
    pub fn set_ctx(&self, ctx: std::sync::Arc<crate::app::router::Ctx>) {
        *self.ctx.lock().unwrap_or_else(|e| e.into_inner()) = Some(ctx);
    }

    /// 运行期配置回填（`run` 里只有一处），`adi` 起子服务时复制用。
    pub fn set_cfg(&self, cfg: std::sync::Arc<crate::config::Config>) {
        *self.cfg.lock().unwrap_or_else(|e| e.into_inner()) = Some(cfg);
    }

    fn cfg(&self) -> Option<std::sync::Arc<crate::config::Config>> {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// `AddInbound` 真正起监听：官方 `handlerServer.AddInbound` 会 `AddHandler`，inbound
    /// manager 当场 `Start()` 这个 handler，端口立刻可连。rxray 早先只往 API 快照里塞一条，
    /// `lsi` 能看到、端口却没人听 —— 这里按启动时同一条路径补上监听。
    async fn start_dynamic_inbound(
        &self,
        inbound: &Value,
    ) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
        let Some(ctx) = self.ctx() else {
            return Err("app/proxyman/command: api has no runtime context".to_string());
        };
        let Some(cfg) = self.cfg() else {
            return Err("app/proxyman/command: api has no runtime config".to_string());
        };
        let bytes =
            crate::pbjson::encode_message("xray.core.Config", &json!({"inbound": [inbound]}))
                .map_err(|e| format!("app/proxyman/command: failed to re-encode inbound: {e}"))?;
        let raw = crate::conf::pb2conf::config_from_pb(&bytes)
            .map_err(|e| format!("app/proxyman/command: failed to decode inbound: {e}"))?;
        let parsed: crate::config::Config = serde_json::from_value(raw)
            .map_err(|e| format!("app/proxyman/command: failed to parse inbound: {e}"))?;
        let inb = parsed
            .inbounds
            .first()
            .cloned()
            .ok_or_else(|| "app/proxyman/command: no valid inbound found".to_string())?;
        crate::app::run::spawn_inbound_listeners(ctx, cfg.as_ref(), &inb, &[], true).await
    }

    fn register_dynamic(&self, tag: String, handles: Vec<tokio::task::JoinHandle<()>>) {
        if handles.is_empty() {
            return;
        }
        self.dynamic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag, handles);
    }

    /// 停掉 `adi` 起的监听；返回是否确实停过（配置里原本就有的入站返回 false）。
    fn stop_dynamic(&self, tag: &str) -> bool {
        // 官方 #7545：`RemoveInbound` 取消入站 ctx，该入站在跑的连接一起结束。
        crate::obs::conn_slot::close_tag(tag);
        let handles = self
            .dynamic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tag);
        match handles {
            Some(list) => {
                for h in list {
                    h.abort();
                }
                true
            }
            None => false,
        }
    }

    fn ctx(&self) -> Option<std::sync::Arc<crate::app::router::Ctx>> {
        self.ctx.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 用 `confpb::build_config` 把原始配置编成 pb，再 dump 回 JSON 取三段。
    pub fn from_raw(raw: Option<&Value>) -> ApiState {
        let state = ApiState::default();
        let Some(raw) = raw else { return state };
        let bytes = match crate::confpb::build_config(raw) {
            Ok(b) => b,
            Err(_) => return state,
        };
        let dumped = match crate::pbjson::dump_message_for_api("xray.core.Config", &bytes) {
            Some(v) => v,
            None => return state,
        };
        {
            let mut d = state.data();
            d.inbounds = dumped
                .get("inbound")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            d.outbounds = dumped
                .get("outbound")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
        }
        if let Some(apps) = dumped.get("app").and_then(|v| v.as_array()) {
            for app in apps {
                if app.get("_TypedMessage_").and_then(|v| v.as_str())
                    != Some("xray.app.router.Config")
                {
                    continue;
                }
                let mut d = state.data();
                if let Some(rules) = app.get("rule").and_then(|v| v.as_array()) {
                    for rule in rules {
                        let rule_tag = rule
                            .get("ruleTag")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let out_tag = rule
                            .get("TargetTag")
                            .and_then(|t| t.get("Tag"))
                            .and_then(|v| v.as_str())
                            .or_else(|| rule.get("outboundTag").and_then(|v| v.as_str()))
                            .unwrap_or("")
                            .to_string();
                        d.rules.push(json!({"ruleTag": rule_tag, "tag": out_tag}));
                    }
                }
                if let Some(bs) = app.get("balancingRule").and_then(|v| v.as_array()) {
                    for b in bs {
                        if let Some(tag) = b.get("tag").and_then(|v| v.as_str()) {
                            let selectors = b
                                .get("outboundSelector")
                                .and_then(|v| v.as_array())
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                        .collect::<Vec<String>>()
                                })
                                .unwrap_or_default();
                            d.balancers.push((tag.to_string(), selectors));
                        }
                    }
                }
            }
        }
        state
    }
}

pub async fn serve(listen: &str, state: Arc<ApiState>) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("rxray: api listening on {listen}");
    loop {
        let (client, _) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let _ = serve_conn(client, state).await;
        });
    }
}

async fn serve_conn(client: tokio::net::TcpStream, state: Arc<ApiState>) -> io::Result<()> {
    let mut conn = h2::server::handshake(client)
        .await
        .map_err(io::Error::other)?;
    while let Some(req) = conn.accept().await {
        let (req, mut respond) = match req {
            Ok(v) => v,
            Err(_) => break,
        };
        let state = state.clone();
        tokio::spawn(async move {
            let path = req.uri().path().to_string();
            let mut body = req.into_body();
            let mut buf = Vec::new();
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(data) => {
                        let len = data.len();
                        let _ = body.flow_control().release_capacity(len);
                        buf.extend_from_slice(&data);
                    }
                    Err(_) => break,
                }
            }
            // 若存在 5 字节的 gRPC 前缀则剥掉。
            let payload = if buf.len() >= 5 && buf[0] == 0 {
                &buf[5..]
            } else {
                &buf[..]
            };
            let (name, reset) = decode_request(payload);

            let mut msg = Vec::new();
            let mut status = 0u64;
            let mut err = String::new();
            match path.as_str() {
                "/xray.app.stats.command.StatsService/GetStats" => {
                    let value = crate::stats::get(&name, reset).unwrap_or(0);
                    let stat = stat_message(&name, value);
                    put_message(1, &stat, &mut msg);
                }
                "/xray.app.stats.command.StatsService/QueryStats" => {
                    for (n, v) in crate::stats::query(&name, reset) {
                        let stat = stat_message(&n, v);
                        put_message(1, &stat, &mut msg);
                    }
                }
                "/xray.app.stats.command.StatsService/GetSysStats" => {
                    sys_stats_message(&mut msg);
                }
                "/xray.app.stats.command.StatsService/GetStatsOnline" => {
                    // 官方：`GetOnlineMap(name)` 为 nil → NotFound。名字形如
                    // `user>>>email>>>online`，value 是在线 IP 数。
                    match online_email_of(&name)
                        .and_then(|email| crate::stats::online_count(&email).map(|n| (email, n)))
                    {
                        Some((_, n)) => {
                            let stat = stat_message(&name, n as u64);
                            put_message(1, &stat, &mut msg);
                        }
                        None => {
                            status = 5;
                            err = format!("{name} not found.");
                        }
                    }
                }
                "/xray.app.stats.command.StatsService/GetStatsOnlineIpList" => {
                    match online_email_of(&name)
                        .and_then(|email| crate::stats::online_ips(&email).map(|ips| (email, ips)))
                    {
                        Some((_, ips)) => {
                            put_string(1, &name, &mut msg);
                            for (ip, last_seen) in ips {
                                // map<string,int64> 的每项是 `{ key = 1; value = 2; }`
                                let mut entry = Vec::new();
                                put_string(1, &ip, &mut entry);
                                put_u64(2, last_seen as u64, &mut entry);
                                put_message(2, &entry, &mut msg);
                            }
                        }
                        None => {
                            status = 5;
                            err = format!("{name} not found.");
                        }
                    }
                }
                "/xray.app.stats.command.StatsService/GetAllOnlineUsers" => {
                    for email in crate::stats::all_online_users() {
                        put_string(1, &email, &mut msg);
                    }
                }
                "/xray.app.stats.command.StatsService/GetUsersStats" => {
                    let include_traffic = read_varint_field(payload, 1) == Some(1);
                    for u in crate::stats::users_stats(include_traffic) {
                        let mut body = Vec::new();
                        put_string(1, &u.email, &mut body);
                        for (ip, last_seen) in u.ips.iter() {
                            let mut entry = Vec::new();
                            put_string(1, ip, &mut entry);
                            put_u64(2, *last_seen as u64, &mut entry);
                            put_message(2, &entry, &mut body);
                        }
                        if include_traffic {
                            let mut traffic = Vec::new();
                            put_u64(1, u.uplink, &mut traffic);
                            put_u64(2, u.downlink, &mut traffic);
                            put_message(3, &traffic, &mut body);
                        }
                        put_message(1, &body, &mut msg);
                    }
                }
                "/xray.app.log.command.LoggerService/RestartLogger" => {
                    // 官方 `log.RestartLogger()`：按原路径重开文件（日志轮转），失败不影响响应。
                    let _ = crate::logsink::restart();
                }
                "/xray.app.proxyman.command.HandlerService/ListInbounds" => {
                    let only_tags = read_varint_field(payload, 1) == Some(1);
                    let items: Vec<Value> = {
                        let d = state.data();
                        d.inbounds
                            .iter()
                            .map(|i| {
                                if only_tags {
                                    json!({"tag": i.get("tag").cloned().unwrap_or(Value::Null)})
                                } else {
                                    i.clone()
                                }
                            })
                            .collect()
                    };
                    encode_into(
                        "xray.app.proxyman.command.ListInboundsResponse",
                        &json!({"inbounds": items}),
                        &mut msg,
                        &mut status,
                        &mut err,
                    );
                }
                "/xray.app.proxyman.command.HandlerService/ListOutbounds" => {
                    let outbounds = state.data().outbounds.clone();
                    encode_into(
                        "xray.app.proxyman.command.ListOutboundsResponse",
                        &json!({"outbounds": outbounds}),
                        &mut msg,
                        &mut status,
                        &mut err,
                    );
                }
                "/xray.app.proxyman.command.HandlerService/GetInboundUsers" => {
                    let tag = read_string_field(payload, 1).unwrap_or_default();
                    let email = read_string_field(payload, 2).unwrap_or_default();
                    let inbound = state
                        .data()
                        .inbounds
                        .iter()
                        .find(|i| tag_of(i) == tag)
                        .cloned();
                    match inbound {
                        None => {
                            status = 2;
                            err = format!("app/proxyman/command: failed to get handler: {tag} > app/proxyman/inbound: handler not found: {tag}");
                        }
                        Some(inbound) => match live_users_pb(&tag)
                            .or_else(|| crate::confpb::inbound_users_for_api(&inbound))
                        {
                            None => {
                                status = 2;
                                err =
                                    "app/proxyman/command: proxy is not a UserManager".to_string();
                            }
                            Some(users) => {
                                let list: Vec<Value> = if email.is_empty() {
                                    users
                                } else {
                                    // 官方 `ToProtoUser(GetUser(email))`：找不到也给一个空 User。
                                    users
                                        .into_iter()
                                        .find(|u| {
                                            u.get("email").and_then(|e| e.as_str())
                                                == Some(email.as_str())
                                        })
                                        .map(|u| vec![u])
                                        .unwrap_or_else(|| vec![json!({})])
                                };
                                encode_into(
                                    "xray.app.proxyman.command.GetInboundUserResponse",
                                    &json!({"users": list}),
                                    &mut msg,
                                    &mut status,
                                    &mut err,
                                );
                            }
                        },
                    }
                }
                "/xray.app.proxyman.command.HandlerService/GetInboundUsersCount" => {
                    let tag = read_string_field(payload, 1).unwrap_or_default();
                    let inbound = state
                        .data()
                        .inbounds
                        .iter()
                        .find(|i| tag_of(i) == tag)
                        .cloned();
                    match inbound {
                        None => {
                            status = 2;
                            err = format!("app/proxyman/command: failed to get handler: {tag} > app/proxyman/inbound: handler not found: {tag}");
                        }
                        Some(inbound) => match live_users_pb(&tag)
                            .or_else(|| crate::confpb::inbound_users_for_api(&inbound))
                        {
                            None => {
                                status = 2;
                                err =
                                    "app/proxyman/command: proxy is not a UserManager".to_string();
                            }
                            Some(users) => {
                                put_tagged(1, 0, &mut msg);
                                varint(users.len() as u64, &mut msg);
                            }
                        },
                    }
                }
                "/xray.app.proxyman.command.HandlerService/AddInbound" => {
                    match crate::pbjson::dump_message_for_api(
                        "xray.app.proxyman.command.AddInboundRequest",
                        payload,
                    ) {
                        None => {
                            status = 2;
                            err = "app/proxyman/command: failed to unmarshal request".to_string();
                        }
                        Some(v) => {
                            let inbound = v.get("inbound").cloned().unwrap_or_else(|| json!({}));
                            let tag = tag_of(&inbound);
                            let exists = state.data().inbounds.iter().any(|i| tag_of(i) == tag);
                            if exists {
                                status = 2;
                                err = format!("app/proxyman/inbound: existing tag found: {tag}");
                            } else {
                                match state.start_dynamic_inbound(&inbound).await {
                                    Ok(handles) => {
                                        state.data().inbounds.push(inbound);
                                        state.register_dynamic(tag, handles);
                                    }
                                    Err(e) => {
                                        status = 2;
                                        err = e;
                                    }
                                }
                            }
                        }
                    }
                }
                "/xray.app.proxyman.command.HandlerService/RemoveInbound" => {
                    let tag = read_string_field(payload, 1).unwrap_or_default();
                    // 动态加的监听要一起撤，否则端口还占着。
                    state.stop_dynamic(&tag);
                    let mut d = state.data();
                    match d.inbounds.iter().position(|i| tag_of(i) == tag) {
                        Some(pos) => {
                            d.inbounds.remove(pos);
                        }
                        None => {
                            status = 2;
                            err =
                                "common: not enough information for making a decision".to_string();
                        }
                    }
                }
                "/xray.app.proxyman.command.HandlerService/AlterInbound" => {
                    let tag = read_string_field(payload, 1).unwrap_or_default();
                    let req = crate::pbjson::dump_message_for_api(
                        "xray.app.proxyman.command.AlterInboundRequest",
                        payload,
                    );
                    let op = req
                        .as_ref()
                        .and_then(|v| v.get("operation"))
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let op_type = op
                        .get("_TypedMessage_")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let pos_opt = {
                        let d = state.data();
                        d.inbounds.iter().position(|i| tag_of(i) == tag)
                    };
                    let Some(pos) = pos_opt else {
                        status = 2;
                        err = format!("app/proxyman/command: failed to get handler: {tag} > app/proxyman/inbound: handler not found: {tag}");
                        reply_now(status, &err, respond).await;
                        return;
                    };
                    // 官方 `Validator.Del("")` 在 `RemoveUser` 最前面就返回，先处理掉，
                    // 顺便避免把快照锁跨 await 持有。
                    if op_type.ends_with("RemoveUserOperation")
                        && op
                            .get("email")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .is_empty()
                    {
                        let proto = {
                            let d = state.data();
                            inbound_proto_name(&d.inbounds[pos])
                        };
                        status = 2;
                        err = format!("proxy/{proto}: Email must not be empty.");
                        reply_now(status, &err, respond).await;
                        return;
                    }
                    // `lsi` 读的是 handler 的静态 `ProxySettings`（官方 `ListInbounds`），
                    // 而 `GetInboundUsers`/鉴权读的是 validator。vless 的运行期用户表就绪后，
                    // 两者必须分开：改表不能动快照，否则 `lsi` 会比官方多出用户。
                    let live_table = live_user_table(&tag);
                    let proto = inbound_proto_name(&state.data().inbounds[pos]);
                    let mut d = state.data();
                    if !is_user_manager(&d.inbounds[pos]) {
                        status = 2;
                        err = "app/proxyman/command: proxy is not a UserManager".to_string();
                    } else if op_type.ends_with("AddUserOperation") {
                        let user = op.get("user").cloned().unwrap_or_else(|| json!({}));
                        if let Some(table) = live_table.as_ref() {
                            if let Err(e) = live_add_user(table, &user) {
                                status = 2;
                                err = format!("proxy/{proto}: {e}");
                            }
                        } else {
                            let email = user
                                .get("email")
                                .and_then(|e| e.as_str())
                                .unwrap_or("")
                                .to_string();
                            let exists = d.inbounds[pos]
                                .get("proxySettings")
                                .and_then(|p| p.get("users"))
                                .and_then(|u| u.as_array())
                                .map(|list| {
                                    list.iter().any(|u| {
                                        u.get("email").and_then(|e| e.as_str())
                                            == Some(email.as_str())
                                    })
                                })
                                .unwrap_or(false);
                            if exists {
                                status = 2;
                                err = format!("proxy/{proto}: User {email} already exists.");
                            } else {
                                let users = d.inbounds[pos]
                                    .as_object_mut()
                                    .and_then(|o| o.get_mut("proxySettings"))
                                    .and_then(|p| p.as_object_mut())
                                    .map(|p| {
                                        p.entry("users").or_insert_with(|| Value::Array(Vec::new()))
                                    });
                                match users.and_then(|u| u.as_array_mut()) {
                                    Some(list) => list.push(user),
                                    None => {
                                        status = 13;
                                        err = "app/proxyman/command: cannot add user".to_string();
                                    }
                                }
                            }
                        }
                    } else if op_type.ends_with("RemoveUserOperation") {
                        let email = op
                            .get("email")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if let Some(table) = live_table.as_ref() {
                            match live_remove_user(table, &email) {
                                Ok(()) => {
                                    // 官方 #7545：删掉用户就把他的连接一起结束。
                                    crate::obs::conn_slot::close_user(&tag, &email)
                                }
                                Err(e) => {
                                    status = 2;
                                    err = format!("proxy/{proto}: {e}");
                                }
                            }
                        } else {
                            let existed = d.inbounds[pos]
                                .get("proxySettings")
                                .and_then(|p| p.get("users"))
                                .and_then(|u| u.as_array())
                                .map(|list| {
                                    list.iter().any(|u| {
                                        u.get("email").and_then(|e| e.as_str())
                                            == Some(email.as_str())
                                    })
                                })
                                .unwrap_or(false);
                            if existed {
                                if let Some(list) = d.inbounds[pos]
                                    .as_object_mut()
                                    .and_then(|o| o.get_mut("proxySettings"))
                                    .and_then(|p| p.as_object_mut())
                                    .and_then(|p| p.get_mut("users"))
                                    .and_then(|u| u.as_array_mut())
                                {
                                    list.retain(|u| {
                                        u.get("email").and_then(|e| e.as_str())
                                            != Some(email.as_str())
                                    });
                                }
                            } else {
                                status = 2;
                                err = format!("proxy/{proto}: User {email} not found.");
                            }
                        }
                    } else {
                        status = 2;
                        err = "app/proxyman/command: not an inbound operation".to_string();
                    }
                }
                "/xray.app.proxyman.command.HandlerService/AddOutbound" => {
                    match crate::pbjson::dump_message_for_api(
                        "xray.app.proxyman.command.AddOutboundRequest",
                        payload,
                    ) {
                        None => {
                            status = 2;
                            err = "app/proxyman/command: failed to unmarshal request".to_string();
                        }
                        Some(v) => {
                            let outbound = v.get("outbound").cloned().unwrap_or_else(|| json!({}));
                            let tag = tag_of(&outbound);
                            let mut d = state.data();
                            if d.outbounds.iter().any(|o| tag_of(o) == tag) {
                                status = 2;
                                err = format!("app/proxyman/outbound: existing tag found: {tag}");
                            } else {
                                d.outbounds.push(outbound);
                            }
                        }
                    }
                }
                "/xray.app.proxyman.command.HandlerService/RemoveOutbound" => {
                    let tag = read_string_field(payload, 1).unwrap_or_default();
                    let mut d = state.data();
                    if let Some(pos) = d.outbounds.iter().position(|o| tag_of(o) == tag) {
                        d.outbounds.remove(pos);
                    }
                }
                "/xray.app.router.command.RoutingService/TestRoute" => {
                    // 启动竞态：listen 已经能连、`Ctx` 还没回填时，第一发 `TestRoute`
                    // 会落到「没有路由信息」。官方那边 Ctx 与 api 入站是同一次装配，
                    // 不会出现这个窗口；这里等最多 3s，把窗口盖掉。
                    if state.ctx().is_none() && state.ctx_expected() {
                        for _ in 0..120 {
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                            if state.ctx().is_some() {
                                break;
                            }
                        }
                    }
                    match test_route(state.ctx().as_ref(), payload) {
                        Ok(m) => msg = m,
                        Err((st, e)) => {
                            status = st;
                            err = e;
                        }
                    }
                }
                "/xray.app.router.command.RoutingService/ListRule" => {
                    let rules = state.data().rules.clone();
                    encode_into(
                        "xray.app.router.command.ListRuleResponse",
                        &json!({"rules": rules}),
                        &mut msg,
                        &mut status,
                        &mut err,
                    );
                }
                "/xray.app.router.command.RoutingService/AddRule" => {
                    let should_append = read_varint_field(payload, 2) == Some(1);
                    let req = crate::pbjson::dump_message_for_api(
                        "xray.app.router.command.AddRuleRequest",
                        payload,
                    );
                    let config = req
                        .as_ref()
                        .and_then(|v| v.get("config"))
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let new_rules = config
                        .get("rule")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let mut d = state.data();
                    if !should_append {
                        d.rules.clear();
                        d.balancers.clear();
                    }
                    let mut seen: Vec<String> = d
                        .rules
                        .iter()
                        .map(rule_tag_of)
                        .filter(|t| !t.is_empty())
                        .collect();
                    for rule in new_rules {
                        let rule_tag = rule_tag_of(&rule);
                        if !rule_tag.is_empty() && seen.contains(&rule_tag) {
                            status = 2;
                            err = format!("app/router: duplicate ruleTag {rule_tag}");
                            break;
                        }
                        if !rule_tag.is_empty() {
                            seen.push(rule_tag.clone());
                        }
                        if let Some(btag) = rule.get("balancingTag").and_then(|v| v.as_str()) {
                            if !d.balancers.iter().any(|(t, _)| t == btag) {
                                status = 2;
                                err = format!("app/router: balancer {btag} not found");
                                break;
                            }
                        }
                        let out_tag = rule
                            .get("TargetTag")
                            .and_then(|t| t.get("Tag"))
                            .and_then(|v| v.as_str())
                            .or_else(|| rule.get("outboundTag").and_then(|v| v.as_str()))
                            .unwrap_or("")
                            .to_string();
                        d.rules.push(json!({"ruleTag": rule_tag, "tag": out_tag}));
                    }
                    if let Some(bs) = config.get("balancingRule").and_then(|v| v.as_array()) {
                        for b in bs {
                            if let Some(tag) = b.get("tag").and_then(|v| v.as_str()) {
                                let selectors = b
                                    .get("outboundSelector")
                                    .and_then(|v| v.as_array())
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                            .collect::<Vec<String>>()
                                    })
                                    .unwrap_or_default();
                                if !d.balancers.iter().any(|(t, _)| t == tag) {
                                    d.balancers.push((tag.to_string(), selectors));
                                }
                            }
                        }
                    }
                }
                "/xray.app.router.command.RoutingService/RemoveRule" => {
                    let rule_tag = read_string_field(payload, 1).unwrap_or_default();
                    let mut d = state.data();
                    if rule_tag.is_empty() {
                        status = 2;
                        err = "app/router: empty tag name!".to_string();
                    } else {
                        d.rules.retain(|r| rule_tag_of(r) != rule_tag);
                    }
                }
                "/xray.app.router.command.RoutingService/GetBalancerInfo" => {
                    let tag = read_string_field(payload, 1).unwrap_or_default();
                    let d = state.data();
                    if let Some((_, selectors)) = d.balancers.iter().find(|(t, _)| *t == tag) {
                        let override_target = d.overrides.get(&tag).cloned().unwrap_or_default();
                        let candidates: Vec<String> = d
                            .outbounds
                            .iter()
                            .map(tag_of)
                            .filter(|t| {
                                selectors
                                    .iter()
                                    .any(|s| !s.is_empty() && (t == s || t.starts_with(s.as_str())))
                            })
                            .collect();
                        let principle = candidates.first().cloned().unwrap_or_default();
                        let balancer = json!({
                            "override": {"target": override_target},
                            "principleTarget": {"tag": if principle.is_empty() { Vec::<String>::new() } else { vec![principle] }},
                        });
                        encode_into(
                            "xray.app.router.command.GetBalancerInfoResponse",
                            &json!({"balancer": balancer}),
                            &mut msg,
                            &mut status,
                            &mut err,
                        );
                    } else {
                        status = 2;
                        err = "app/router: cannot find tag".to_string();
                    }
                }
                "/xray.app.router.command.RoutingService/OverrideBalancerTarget" => {
                    let balancer_tag = read_string_field(payload, 1).unwrap_or_default();
                    let target = read_string_field(payload, 2).unwrap_or_default();
                    let mut d = state.data();
                    if d.balancers.iter().any(|(t, _)| *t == balancer_tag) {
                        d.overrides.insert(balancer_tag.clone(), target.clone());
                        crate::route::set_balancer_override(&balancer_tag, &target);
                    } else {
                        status = 2;
                        err = "app/router: cannot find tag".to_string();
                    }
                }
                _ => status = 12, // UNIMPLEMENTED
            }
            let mut resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .header("grpc-encoding", "identity")
                .body(())
                .unwrap();
            if status != 0 {
                resp.headers_mut()
                    .insert("grpc-status", status.to_string().parse().unwrap());
                if !err.is_empty() {
                    if let Ok(v) = percent_encode_grpc(&err).parse() {
                        resp.headers_mut().insert("grpc-message", v);
                    }
                }
            }
            let trailers_only = status != 0;
            let Ok(mut send) = respond.send_response(resp, trailers_only) else {
                return;
            };
            if !trailers_only {
                let framed = grpc_frame(&msg);
                let _ = send.send_data(Bytes::from(framed), false);
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                let _ = send.send_trailers(trailers);
            }
        });
    }
    Ok(())
}

/// 供分支内提前返回的错误响应（AlterInbound 的 handler 不存在早退路径）。
async fn reply_now(status: u64, err: &str, mut respond: h2::server::SendResponse<Bytes>) {
    let mut resp = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    resp.headers_mut()
        .insert("grpc-status", status.to_string().parse().unwrap());
    if !err.is_empty() {
        if let Ok(v) = percent_encode_grpc(err).parse() {
            resp.headers_mut().insert("grpc-message", v);
        }
    }
    let _ = respond.send_response(resp, true);
}

fn encode_into(
    type_name: &str,
    value: &Value,
    msg: &mut Vec<u8>,
    status: &mut u64,
    err: &mut String,
) {
    match crate::pbjson::encode_message(type_name, value) {
        Ok(b) => *msg = b,
        Err(e) => {
            *status = 13;
            *err = e;
        }
    }
}

/// 从 `user>>>email>>>online` 里取 email；不是这张表的名字则返回 `None`
/// （官方 `GetOnlineMap` 对其它前缀同样返回 nil）。
fn online_email_of(name: &str) -> Option<String> {
    let rest = name.strip_prefix("user>>>")?;
    let email = rest.strip_suffix(">>>online")?;
    if email.is_empty() {
        return None;
    }
    Some(email.to_string())
}

fn tag_of(v: &Value) -> String {
    v.get("tag")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string()
}

fn rule_tag_of(v: &Value) -> String {
    v.get("ruleTag")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string()
}

/// 是否支持用户管理的入站协议（官方 `proxy.UserManager`）。
/// dump 的 proxySettings 不带 typed 名，这里按字段形状判定：带 `users` 数组的
/// vless/vmess/trojan/shadowsocks 等支持用户管理，socks 的 `{auth,udpEnabled}` 不支持。
/// `GetInboundUsers`/`GetInboundUsersCount` 读 validator（官方 `um.GetUsers`），
/// 所以 `adu` 之后能看到新用户；`lsi` 读 handler 的静态 `ProxySettings`，看不到。
pub(crate) fn vless_users_pb(tag: &str) -> Option<Vec<Value>> {
    let table = vless_user_table(tag)?;
    let is_vmess = user_table_is_vmess(tag);
    // 官方 `GetAll` 遍历的是 email 索引：没有 email 的用户不出现，连带失效（认证表里已经
    // 没有）的人也照样出现。
    let list = table.read().unwrap_or_else(|e| e.into_inner()).all();
    Some(
        list.iter()
            .map(|u| {
                let mut m = serde_json::Map::new();
                if !u.email.is_empty() {
                    m.insert("email".into(), json!(u.email));
                }
                if u.level != 0 {
                    m.insert("level".into(), json!(u.level));
                }
                if is_vmess {
                    // 官方 `vmess.MemoryAccount.ToProto()`：id + securitySettings.type
                    // （`AsAccount` 里已按 `GetSecurityType()` 归一）+ 非空的 testsEnabled。
                    let mut acc = serde_json::Map::new();
                    acc.insert("_TypedMessage_".into(), json!("xray.proxy.vmess.Account"));
                    acc.insert("id".into(), json!(crate::gencmd::fmt_uuid(&u.uuid)));
                    acc.insert(
                        "securitySettings".into(),
                        json!({"type": vmess_security_type(u.security.as_deref())}),
                    );
                    if let Some(t) = vmess_tests_enabled(u.experiments.as_deref()) {
                        acc.insert("testsEnabled".into(), json!(t));
                    }
                    m.insert("account".into(), Value::Object(acc));
                } else {
                    m.insert(
                        "account".into(),
                        json!({
                            "_TypedMessage_": "xray.proxy.vless.Account",
                            "id": crate::gencmd::fmt_uuid(&u.uuid),
                        }),
                    );
                }
                Value::Object(m)
            })
            .collect(),
    )
}

/// 官方 `vmess.MemoryAccount.ToProto()`：`testsEnabled` 不是原样透传，而是按解析出的两个
/// 布尔重拼 —— `AuthenticatedLength` 后面固定跟一个 `|`，`NoTerminationSignal` 再追加。
fn vmess_tests_enabled(raw: Option<&str>) -> Option<String> {
    let raw = raw.unwrap_or("");
    let mut out = String::new();
    if raw.contains("AuthenticatedLength") {
        out.push_str("AuthenticatedLength|");
    }
    if raw.contains("NoTerminationSignal") {
        out.push_str("NoTerminationSignal");
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// `AddUserOperation` 落到运行期表：官方 `protocol.User.ToMemoryUser()` 先解析 account，
/// email 非空且重复时报 `User <email> already exists.`（trojan/vless validator 同一句式）。
pub(crate) fn apply_vless_add_user(
    table: &crate::proto::vless_server::UserTable,
    user: &Value,
) -> Result<(), String> {
    let email = user
        .get("email")
        .and_then(|e| e.as_str())
        .unwrap_or("")
        .to_string();
    let account = user.get("account").cloned().unwrap_or(Value::Null);
    let id = account
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "failed to parse user > vless 用户缺少 id".to_string())?;
    let uuid = crate::config::parse_uuid(id).map_err(|e| format!("failed to parse user > {e}"))?;
    let level = user.get("level").and_then(|l| l.as_u64()).unwrap_or(0) as u32;
    // vmess 的 account 多两个字段：`securitySettings.type` 与 `testsEnabled`。
    let security = account
        .get("securitySettings")
        .and_then(|s| s.get("type"))
        .and_then(|t| t.as_str())
        .map(|t| t.to_string());
    let experiments = account
        .get("testsEnabled")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string());
    let mut table = table.write().unwrap_or_else(|e| e.into_inner());
    // `adu` 下发的 account 里也可以带 `reverse.tag`（官方 `xray.proxy.vless.Reverse`），
    // 带了的用户当场就能建反向通道，与启动配置里的用户同构。
    let reverse = account
        .get("reverse")
        .and_then(|r| r.get("tag"))
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string());
    // email 重复 → `User <email> already exists.`；同 UUID 不报错，官方 `users.Store`
    // 是覆盖语义（认证落到后加的这条，另一个 email 仍留在 email 索引里）。
    table.add(
        crate::proto::vless_server::VlessUser {
            uuid,
            email,
            level,
            security,
            experiments,
            reverse,
        },
        crate::proto::vless_server::user_key(&uuid),
    )
}

/// `RemoveUserOperation`：官方 `Validator.Del`，email 为空报 `Email must not be empty.`，
/// 找不到报 `User <email> not found.`。
///
/// 删的是「这个 email + 它所在的认证键」：同一个 UUID 挂了两个 email 时，删掉其中任一个，
/// 这个 UUID 在官方那边就整条失效（`users.Delete(key)`），另一个人只是从认证表里没了，
/// 仍留在 email 索引里被 `inbounduser` / `inboundusercount` 看到。
pub(crate) fn apply_vless_remove_user(
    table: &crate::proto::vless_server::UserTable,
    email: &str,
) -> Result<(), String> {
    table
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(email)
}

/// `shadowsocks` 的 `GetInboundUsers`：`account` 里回填口令与 cipherType
/// （ss-2022 的 typed message 没有 cipherType，这里就不写）。
fn shadowsocks_users_pb(tag: &str) -> Option<Vec<Value>> {
    let table = shadowsocks_user_table(tag)?;
    let snap = crate::proto::shadowsocks::snapshot(&table);
    Some(
        snap.entries
            .iter()
            .map(|u| {
                let mut m = serde_json::Map::new();
                if !u.email.is_empty() {
                    m.insert("email".into(), json!(u.email));
                }
                if u.level != 0 {
                    m.insert("level".into(), json!(u.level));
                }
                let mut acc = serde_json::Map::new();
                acc.insert(
                    "_TypedMessage_".into(),
                    json!("xray.proxy.shadowsocks.Account"),
                );
                acc.insert("password".into(), json!(u.password));
                if snap.cipher != "UNKNOWN" {
                    acc.insert("cipherType".into(), json!(snap.cipher));
                }
                m.insert("account".into(), Value::Object(acc));
                Value::Object(m)
            })
            .collect(),
    )
}

/// `AddUserOperation` 落到 shadowsocks 运行期表。单用户形态（配置里没写 `clients`）
/// 加人会把鉴权从「单口令」变成「多口令」，ss-2022 还会改变 EIH 解析路径，
/// 官方同样没有这个入口，所以明确拒绝，不静默接受。
fn apply_shadowsocks_add_user(
    table: &crate::proto::shadowsocks::UserTable,
    user: &Value,
) -> Result<(), String> {
    let email = user
        .get("email")
        .and_then(|e| e.as_str())
        .unwrap_or("")
        .to_string();
    if email.is_empty() {
        return Err("Email must not be empty.".to_string());
    }
    let account = user.get("account").cloned().unwrap_or(Value::Null);
    // ss-2022 的 `Account` 字段是 `key`（`confpb` 的 `Shadowsocks2022Account`），
    // 老 cipher 才是 `password`；两种都认，避免 `adu` 在 2022 上被误判成缺口令。
    let password = account
        .get("password")
        .or_else(|| account.get("key"))
        .and_then(|p| p.as_str())
        .or_else(|| user.get("password").and_then(|p| p.as_str()))
        .unwrap_or("")
        .to_string();
    if password.is_empty() {
        return Err("Shadowsocks password is not specified.".to_string());
    }
    let level = user.get("level").and_then(|l| l.as_u64()).unwrap_or(0) as u32;
    let mut guard = table.write().unwrap_or_else(|e| e.into_inner());
    if !guard.multi {
        return Err("shadowsocks: 单用户形态不支持运行期加用户，请配置 clients".to_string());
    }
    if guard
        .entries
        .iter()
        .any(|u| u.email.eq_ignore_ascii_case(&email))
    {
        return Err(format!("User {email} already exists."));
    }
    guard.entries.push(crate::proto::shadowsocks::UserEntry {
        password,
        email,
        level,
    });
    Ok(())
}

fn apply_shadowsocks_remove_user(
    table: &crate::proto::shadowsocks::UserTable,
    email: &str,
) -> Result<(), String> {
    if email.is_empty() {
        return Err("Email must not be empty.".to_string());
    }
    let mut guard = table.write().unwrap_or_else(|e| e.into_inner());
    match guard
        .entries
        .iter()
        .position(|u| u.email.eq_ignore_ascii_case(email))
    {
        Some(i) => {
            guard.entries.remove(i);
            Ok(())
        }
        None => Err(format!("User {email} not found.")),
    }
}

/// trojan 的 `GetInboundUsers`：官方 `trojan.Validator.GetAll` 只遍历 email map，
/// 所以 **email 为空的用户既不出现也不计数**（与 vless 的 users map 语义不同）。
pub(crate) fn trojan_users_pb(tag: &str) -> Option<Vec<Value>> {
    let table = trojan_user_table(tag)?;
    // 官方 `trojan.Validator.GetAll` 遍历 email map：空 email 的用户不出现也不计数，
    // 同口令换 email 被覆盖掉的那个人**仍在**（`Add` 只覆盖认证表，不动 email 索引）。
    let list = table.read().unwrap_or_else(|e| e.into_inner()).all();
    Some(
        list.iter()
            .map(|u| {
                let mut m = serde_json::Map::new();
                m.insert("email".into(), json!(u.email));
                if u.level != 0 {
                    m.insert("level".into(), json!(u.level));
                }
                m.insert(
                    "account".into(),
                    json!({
                        "_TypedMessage_": "xray.proxy.trojan.Account",
                        "password": u.password,
                    }),
                );
                Value::Object(m)
            })
            .collect(),
    )
}

/// `AddUserOperation` 落到 trojan 运行期表：官方 `trojan.Validator.Add` 先看 email，
/// 非空且重复报 `User <email> already exists.`（不区分大小写）；email 为空照存不报错。
/// 同 password 换 email 时按 key 覆盖，不报错。
pub(crate) fn apply_trojan_add_user(
    table: &crate::proto::trojan_server::TrojanUserTable,
    user: &Value,
) -> Result<(), String> {
    let email = user
        .get("email")
        .and_then(|e| e.as_str())
        .unwrap_or("")
        .to_string();
    let account = user.get("account").cloned().unwrap_or(Value::Null);
    let password = account
        .get("password")
        .and_then(|v| v.as_str())
        .filter(|p| !p.is_empty())
        .ok_or_else(|| "failed to parse user > trojan 用户缺少 password".to_string())?
        .to_string();
    let level = user.get("level").and_then(|l| l.as_u64()).unwrap_or(0) as u32;
    // email 重复 → `User <email> already exists.`；同口令换 email 不报错，官方
    // `users.Store(key)` 覆盖认证，旧 email 仍留在 email 索引里。
    table.write().unwrap_or_else(|e| e.into_inner()).add(
        crate::proto::trojan_server::TrojanUser {
            email,
            level,
            password: password.clone(),
        },
        crate::proto::trojan_server::user_key(&password),
    )
}

/// `RemoveUserOperation`：官方 `trojan.Validator.Del`，email 为空报
/// `Email must not be empty.`，找不到报 `User <email> not found.`。
///
/// 删的是 email + 它所在的口令键：同一个口令挂两个 email 时，删掉任一个，这个口令就整条失效，
/// 另一个人留在 email 索引里（官方 `Del` 只 `email.Delete(le)` + `users.Delete(key)`）。
pub(crate) fn apply_trojan_remove_user(
    table: &crate::proto::trojan_server::TrojanUserTable,
    email: &str,
) -> Result<(), String> {
    table
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(email)
}

fn is_user_manager(inbound: &Value) -> bool {
    // vless/trojan/ss 的 proxySettings 是 `users[]`；vmess 的 `inbound.Config` 只有单个
    // `user`（官方 `vmess.Handler` 照样实现 `UserManager`），两者都算。
    let p = inbound.get("proxySettings").unwrap_or(&Value::Null);
    match p.get("users") {
        Some(u) => u.is_array(),
        // vmess 的重复字段名就是 `user`（repeated，dump 成数组）。
        None => p.get("user").map(|u| u.is_array()).unwrap_or(false),
    }
}

/// 从 shape 推断协议名（用于复刻 `proxy/<proto>: ...` 错误前缀）。
fn inbound_proto_name(inbound: &Value) -> &'static str {
    let p = inbound.get("proxySettings").unwrap_or(&Value::Null);
    // 快照里的 proxySettings 带 typed 名，直接读最准；形状判定只在缺 typed 名时兜底。
    match p
        .get("_TypedMessage_")
        .and_then(|v| v.as_str())
        .unwrap_or("")
    {
        "xray.proxy.trojan.ServerConfig" => return "trojan",
        "xray.proxy.vless.inbound.Config" => return "vless",
        // 官方 vmess 的 `AddUser`/`RemoveUser` 报错挂在 inbound 层，
        // 前缀是 `proxy/vmess/inbound:` 而不是 `proxy/vmess:`。
        "xray.proxy.vmess.inbound.Config" => return "vmess/inbound",
        "xray.proxy.shadowsocks.ServerConfig" => return "shadowsocks",
        "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => return "shadowsocks-2022",
        _ => {}
    }
    if p.get("decryption").is_some() || p.get("flow").is_some() {
        return "vless";
    }
    if p.get("users")
        .and_then(|u| u.as_array())
        .and_then(|a| a.first())
        .and_then(|u| u.get("account"))
        .map(|a| a.get("security").is_some() || a.get("alterId").is_some())
        .unwrap_or(false)
    {
        return "vmess";
    }
    if p.get("fallbacks").is_some() {
        return "trojan";
    }
    if p.get("method").is_some() {
        return "shadowsocks";
    }
    "inbound"
}

/// 进程近似 runtime 统计。官方是 Go runtime.MemStats，rxray 用本进程数值填充，
/// 键集与顺序保持一致（值无法一致，属已知限制）。
fn sys_stats_message(out: &mut Vec<u8>) {
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    let rss = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|t| {
            t.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|pages| pages * 4096)
        .unwrap_or(1)
        .max(1);
    let threads = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines().find(|l| l.starts_with("Threads:")).and_then(|l| {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
            })
        })
        .unwrap_or(1)
        .max(1);
    let uptime = start.elapsed().as_secs().max(1);
    let mut field = |num: u8, val: u64| {
        put_tagged(num, 0, out);
        varint(val, out);
    };
    field(1, threads);
    field(2, 1);
    field(3, rss);
    field(4, rss);
    field(5, rss);
    field(6, (rss / 64).max(1));
    field(7, (rss / 128).max(1));
    field(8, (rss / 128).max(1));
    field(9, 1);
    field(10, uptime);
}

fn put_message(field: u8, body: &[u8], out: &mut Vec<u8>) {
    put_tagged(field, 2, out);
    varint(body.len() as u64, out);
    out.extend_from_slice(body);
}

/// gRPC 的 `grpc-message` 编码：仅转义不可见字符与 `%`。
fn percent_encode_grpc(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch == '%' || !(0x20..0x7f).contains(&(ch as u32)) {
            out.push_str(&format!("%{:02X}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// 读取某个 varint 字段（不处理 packed）。
fn read_varint_field(buf: &[u8], field: u64) -> Option<u64> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let num = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                let v = read_varint(buf, &mut pos)?;
                if num == field {
                    return Some(v);
                }
            }
            1 => pos += 8,
            5 => pos += 4,
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if num == field {
                    return Some(len as u64);
                }
                pos += len;
            }
            _ => return None,
        }
        if pos > buf.len() {
            return None;
        }
    }
    None
}

/// 读取某个 string 字段。
fn read_string_field(buf: &[u8], field: u64) -> Option<String> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let num = tag >> 3;
        let wt = tag & 7;
        match wt {
            0 => {
                read_varint(buf, &mut pos)?;
            }
            1 => pos += 8,
            5 => pos += 4,
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return None;
                }
                if num == field {
                    return Some(String::from_utf8_lossy(&buf[pos..pos + len]).to_string());
                }
                pos += len;
            }
            _ => return None,
        }
    }
    None
}

/// 一条 `TestRouteRequest`。
#[derive(Default)]
struct TrCtx {
    inbound: String,
    network: u64,
    source_ips: Vec<Vec<u8>>,
    target_ips: Vec<Vec<u8>>,
    source_port: u64,
    target_port: u64,
    domain: String,
    protocol: String,
    user: String,
    attrs: Vec<(String, String)>,
    local_ips: Vec<Vec<u8>>,
    local_port: u64,
    selectors: Vec<String>,
}

/// 遍历一层 protobuf 字段：`f(field, payload_bytes, varint_value)`。
fn walk_pb(buf: &[u8], mut f: impl FnMut(u64, &[u8], u64)) -> Option<()> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let num = tag >> 3;
        match tag & 7 {
            0 => {
                let v = read_varint(buf, &mut pos)?;
                f(num, &[], v);
            }
            1 => {
                let end = pos + 8;
                if end > buf.len() {
                    return None;
                }
                f(num, &buf[pos..end], 0);
                pos = end;
            }
            5 => {
                let end = pos + 4;
                if end > buf.len() {
                    return None;
                }
                f(num, &buf[pos..end], 0);
                pos = end;
            }
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return None;
                }
                f(num, &buf[pos..pos + len], 0);
                pos += len;
            }
            _ => return None,
        }
    }
    Some(())
}

fn put_bytes(field: u8, b: &[u8], out: &mut Vec<u8>) {
    put_tagged(field, 2, out);
    varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

fn ip_from_bytes(b: &[u8]) -> Option<std::net::IpAddr> {
    match b.len() {
        4 => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            b[0], b[1], b[2], b[3],
        ))),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

fn parse_routing_context(buf: &[u8], c: &mut TrCtx) -> Option<()> {
    walk_pb(buf, |f, b, v| match f {
        1 => c.inbound = String::from_utf8_lossy(b).to_string(),
        2 => c.network = v,
        3 => c.source_ips.push(b.to_vec()),
        4 => c.target_ips.push(b.to_vec()),
        5 => c.source_port = v,
        6 => c.target_port = v,
        7 => c.domain = String::from_utf8_lossy(b).to_string(),
        8 => c.protocol = String::from_utf8_lossy(b).to_string(),
        9 => c.user = String::from_utf8_lossy(b).to_string(),
        10 => {
            let (mut k, mut val) = (String::new(), String::new());
            let _ = walk_pb(b, |ff, bb, _| match ff {
                1 => k = String::from_utf8_lossy(bb).to_string(),
                2 => val = String::from_utf8_lossy(bb).to_string(),
                _ => {}
            });
            c.attrs.push((k, val));
        }
        13 => c.local_ips.push(b.to_vec()),
        14 => c.local_port = v,
        _ => {}
    })
}

fn parse_test_route_request(buf: &[u8]) -> Option<TrCtx> {
    let mut c = TrCtx::default();
    walk_pb(buf, |f, b, _| match f {
        1 => {
            let _ = parse_routing_context(b, &mut c);
        }
        2 => c.selectors.push(String::from_utf8_lossy(b).to_string()),
        _ => {}
    })?;
    Some(c)
}

/// `api router test`：官方 `app/router/command.(*routingServer).TestRoute`
/// —— 用请求里的 RoutingContext 走一遍真实路由表，命中就回显上下文 + `OutboundTag`；
/// 一条规则都没命中时官方 `PickRoute` 返回 `ErrNoClue`，gRPC 上是
/// status 2 + `common: not enough information for making a decision`。
fn test_route(
    ctx: Option<&std::sync::Arc<crate::app::router::Ctx>>,
    buf: &[u8],
) -> Result<Vec<u8>, (u64, String)> {
    const NO_CLUE: &str = "common: not enough information for making a decision";
    let req = parse_test_route_request(buf).ok_or((13, "unexpected EOF".to_string()))?;
    let Some(ctx) = ctx else {
        return Err((2, NO_CLUE.to_string()));
    };
    let Some(router) = ctx.router.as_ref() else {
        return Err((2, NO_CLUE.to_string()));
    };
    let target_ip = req.target_ips.first().and_then(|b| ip_from_bytes(b));
    // `TargetDomain` 优先当 host；只给了 IP 时用 IP 文本（rxray 的路由入口是单一 host 字符串，
    // 独立的目标 IP 另走 `route_with_rule_ip`，与官方两份字段的语义一致）。
    let host = if !req.domain.is_empty() {
        req.domain.clone()
    } else {
        target_ip.map(|ip| ip.to_string()).unwrap_or_default()
    };
    let network = match req.network {
        2 => "tcp",
        3 => "udp",
        4 => "unix",
        _ => "",
    };
    let meta = crate::route::RouteMeta {
        source: req.source_ips.first().and_then(|b| ip_from_bytes(b)),
        source_port: req.source_port as u16,
        local_ip: req.local_ips.first().and_then(|b| ip_from_bytes(b)),
        local_port: req.local_port as u16,
        user: (!req.user.is_empty()).then(|| req.user.clone()),
        protocol: (!req.protocol.is_empty()).then(|| req.protocol.clone()),
        attrs: (!req.attrs.is_empty()).then(|| req.attrs.clone()),
        ..Default::default()
    };
    let (action, hit, _rule) = router.route_with_rule_ip(
        &host,
        target_ip,
        req.target_port as u16,
        network,
        &req.inbound,
        &meta,
    );
    if !hit {
        return Err((2, NO_CLUE.to_string()));
    }
    // 官方 `PickRoute` 命中 balancer 时返回的是**选出来的成员**（`OutboundTag` 为成员 tag，
    // `OutboundGroupTags` 保持空），轮转序号照样推进。
    let out_tag = match action {
        crate::route::Action::Block => "block".to_string(),
        crate::route::Action::Direct => "direct".to_string(),
        crate::route::Action::Proxy(t) => t,
        crate::route::Action::Balancer(b) => match router.pick_balancer(&b) {
            Ok(t) => t,
            Err(e) => return Err((2, e)),
        },
    };

    // 字段回显与官方 `fieldMap` 一致：selector 为空回全部，否则按**前缀**匹配字段名。
    let want = |name: &str| {
        req.selectors.is_empty() || req.selectors.iter().any(|s| name.starts_with(s.as_str()))
    };
    let mut out = Vec::new();
    if want("inbound") && !req.inbound.is_empty() {
        put_string(1, &req.inbound, &mut out);
    }
    if want("network") && req.network != 0 {
        put_u64(2, req.network, &mut out);
    }
    if want("ip_source") {
        for ip in &req.source_ips {
            put_bytes(3, ip, &mut out);
        }
    }
    if want("ip_target") {
        for ip in &req.target_ips {
            put_bytes(4, ip, &mut out);
        }
    }
    if want("port_source") && req.source_port != 0 {
        put_u64(5, req.source_port, &mut out);
    }
    if want("port_target") && req.target_port != 0 {
        put_u64(6, req.target_port, &mut out);
    }
    if want("domain") && !req.domain.is_empty() {
        put_string(7, &req.domain, &mut out);
    }
    if want("protocol") && !req.protocol.is_empty() {
        put_string(8, &req.protocol, &mut out);
    }
    if want("user") && !req.user.is_empty() {
        put_string(9, &req.user, &mut out);
    }
    if want("attributes") {
        for (k, v) in &req.attrs {
            let mut e = Vec::new();
            put_string(1, k, &mut e);
            put_string(2, v, &mut e);
            put_message(10, &e, &mut out);
        }
    }
    if want("ip_local") {
        for ip in &req.local_ips {
            put_bytes(13, ip, &mut out);
        }
    }
    if want("port_local") && req.local_port != 0 {
        put_u64(14, req.local_port, &mut out);
    }
    if want("outbound") && !out_tag.is_empty() {
        put_string(12, &out_tag, &mut out);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 启动竞态的标志位：默认不「等」，只有 `run` 路径显式标记后才等。
    #[test]
    fn ctx_expected_flag_is_opt_in() {
        let s = ApiState::default();
        assert!(!s.ctx_expected());
        assert!(s.ctx().is_none());
        s.mark_ctx_expected();
        assert!(s.ctx_expected());
        // 标记之后仍然没有 ctx —— 等待逻辑在分派处，这里只确认标志与 ctx 解耦。
        assert!(s.ctx().is_none());
    }

    #[test]
    fn request_round_trip() {
        let mut out = Vec::new();
        put_string(1, "outbound>>>proxy>>>traffic>>>uplink", &mut out);
        put_bool(2, true, &mut out);
        let (name, reset) = decode_request(&out);
        assert_eq!(name, "outbound>>>proxy>>>traffic>>>uplink");
        assert!(reset);
    }

    fn ss_table(
        multi: bool,
        entries: Vec<(&str, &str, u32)>,
    ) -> crate::proto::shadowsocks::UserTable {
        crate::proto::shadowsocks::new_user_table(
            "AES_128_GCM".to_string(),
            multi,
            entries
                .into_iter()
                .map(
                    |(password, email, level)| crate::proto::shadowsocks::UserEntry {
                        password: password.to_string(),
                        email: email.to_string(),
                        level,
                    },
                )
                .collect(),
        )
    }

    /// 多用户形态：加人后表里多一条，重名报错，删人后立刻消失。
    #[test]
    fn shadowsocks_add_and_remove_user() {
        let table = ss_table(true, vec![("psk-a", "a@x", 0)]);
        apply_shadowsocks_add_user(
            &table,
            &json!({"email": "b@x", "level": 1, "account": {"password": "psk-b"}}),
        )
        .unwrap();
        let snap = crate::proto::shadowsocks::snapshot(&table);
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(snap.entries[1].password, "psk-b");
        assert_eq!(snap.entries[1].level, 1);
        // 重名与空 email 都要拒。
        assert!(apply_shadowsocks_add_user(
            &table,
            &json!({"email": "b@x", "account": {"password": "psk-c"}})
        )
        .is_err());
        assert!(
            apply_shadowsocks_add_user(&table, &json!({"account": {"password": "psk-c"}})).is_err()
        );
        // ss-2022 的 Account 字段是 `key`（`adu` 走 confpb 出来的就是这个形状）。
        apply_shadowsocks_add_user(
            &table,
            &json!({"email": "k@x", "account": {"key": "psk-2022"}}),
        )
        .unwrap();
        assert_eq!(
            crate::proto::shadowsocks::snapshot(&table).entries[2].password,
            "psk-2022"
        );
        // 缺口令要拒。
        assert!(apply_shadowsocks_add_user(&table, &json!({"email": "c@x"})).is_err());

        apply_shadowsocks_remove_user(&table, "b@x").unwrap();
        assert_eq!(crate::proto::shadowsocks::snapshot(&table).entries.len(), 2);
        assert!(apply_shadowsocks_remove_user(&table, "b@x").is_err());
        assert!(apply_shadowsocks_remove_user(&table, "").is_err());
    }

    /// 单用户形态：拒绝运行期加人（否则鉴权路径会从单口令变成多口令）。
    #[test]
    fn shadowsocks_rejects_add_on_single_user_form() {
        let table = ss_table(false, vec![("master", "only@x", 0)]);
        let err = apply_shadowsocks_add_user(
            &table,
            &json!({"email": "b@x", "account": {"password": "psk-b"}}),
        )
        .unwrap_err();
        assert!(err.contains("单用户形态"), "{err}");
        assert_eq!(crate::proto::shadowsocks::snapshot(&table).entries.len(), 1);
    }

    /// 同 UUID 挂两个 email：`rmu` 删掉其中一个，另一个连带失效（官方 `Del` 删的是 UUID 键），
    /// 但仍留在 email 索引里被 `GetInboundUsers` 看到 —— 26.11.9 官方二进制实测如此。
    #[test]
    fn vless_remove_user_kills_the_whole_uuid() {
        let mk = |email: &str| crate::proto::vless_server::VlessUser {
            uuid: [7u8; 16],
            email: email.to_string(),
            level: 0,
            security: None,
            experiments: None,
            reverse: None,
        };
        let table: crate::proto::vless_server::UserTable =
            std::sync::Arc::new(std::sync::RwLock::new(
                crate::proto::vless_server::UserIndex::from_users(
                    vec![mk("a@x"), mk("b@x")],
                    |u| crate::proto::vless_server::user_key(&u.uuid),
                )
                .unwrap(),
            ));
        apply_vless_remove_user(&table, "A@x").unwrap();
        let guard = table.read().unwrap();
        assert!(guard.auth().is_empty(), "同 UUID 的另一个用户要连带失效");
        assert_eq!(guard.count(), 1, "b@x 仍在 email 索引里");
        assert!(guard.by_email("b@x").is_some());
        drop(guard);
        assert!(apply_vless_remove_user(&table, "a@x").is_err());
    }

    #[test]
    fn percent_encode_grpc_keeps_printable_and_encodes_special() {
        assert_eq!(percent_encode_grpc("abc"), "abc");
        // 百分号自身必须编码，避免二次转义歧义
        assert_eq!(percent_encode_grpc("a%b"), "a%25b");
        // 空格在 0x20..0x7f 范围内，按实现原样保留
        assert_eq!(percent_encode_grpc("a b"), "a b");
        // 控制字符与 DEL 编码
        assert_eq!(percent_encode_grpc("a\x01b"), "a%01b");
        assert_eq!(percent_encode_grpc("\x7f"), "%7F");
        // 可打印波浪号保留
        assert_eq!(percent_encode_grpc("~"), "~");
    }

    #[test]
    fn ip_from_bytes_v4_v6_and_reject() {
        assert_eq!(
            ip_from_bytes(&[192, 168, 1, 1]),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                192, 168, 1, 1
            )))
        );
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            ip_from_bytes(&v6),
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6)))
        );
        assert_eq!(ip_from_bytes(&[1, 2, 3]), None);
        assert_eq!(ip_from_bytes(&[]), None);
        assert_eq!(ip_from_bytes(&[0u8; 17]), None);
    }

    #[test]
    fn json_field_extractors() {
        let v = serde_json::json!({"tag": "in-1", "ruleTag": "r-9"});
        assert_eq!(tag_of(&v), "in-1");
        assert_eq!(rule_tag_of(&v), "r-9");
        assert_eq!(tag_of(&serde_json::json!({})), "");
        // 非字符串值回退空串
        assert_eq!(rule_tag_of(&serde_json::json!({"ruleTag": 123})), "");

        assert_eq!(
            online_email_of("user>>>alice@x>>>online"),
            Some("alice@x".to_string())
        );
        assert_eq!(online_email_of("user>>>alice@x"), None);
        assert_eq!(online_email_of("other>>>a>>>online"), None);
        assert_eq!(online_email_of("user>>>>>>online"), None);
    }

    #[test]
    fn is_user_manager_shape_detection() {
        assert!(is_user_manager(&serde_json::json!({
            "proxySettings": {"users": [{"email": "a"}]}
        })));
        // vmess 单个重复字段 user（数组形态）也算
        assert!(is_user_manager(&serde_json::json!({
            "proxySettings": {"user": [{"account": {}}]}
        })));
        // users 非数组 → false
        assert!(!is_user_manager(&serde_json::json!({
            "proxySettings": {"users": {"a": 1}}
        })));
        // 无 proxySettings
        assert!(!is_user_manager(&serde_json::json!({})));
        // socks 形态（auth/udpEnabled，无 users/user）不支持用户管理
        assert!(!is_user_manager(&serde_json::json!({
            "proxySettings": {"auth": "x", "udpEnabled": true}
        })));
    }

    #[test]
    fn inbound_proto_name_typed_then_shape() {
        // typed 名优先
        assert_eq!(
            inbound_proto_name(&serde_json::json!({
                "proxySettings": {"_TypedMessage_": "xray.proxy.trojan.ServerConfig"}
            })),
            "trojan"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({
                "proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config"}
            })),
            "vless"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({
                "proxySettings": {"_TypedMessage_": "xray.proxy.vmess.inbound.Config"}
            })),
            "vmess/inbound"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({
                "proxySettings": {"_TypedMessage_": "xray.proxy.shadowsocks_2022.MultiUserServerConfig"}
            })),
            "shadowsocks-2022"
        );
        // 形状兜底
        assert_eq!(
            inbound_proto_name(&serde_json::json!({"proxySettings": {"decryption": "none"}})),
            "vless"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({"proxySettings": {"flow": "xtls-rprx-vision"}})),
            "vless"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({
                "proxySettings": {"users": [{"account": {"security": "aes-128-gcm"}}]}
            })),
            "vmess"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({"proxySettings": {"fallbacks": []}})),
            "trojan"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({"proxySettings": {"method": "aes-256-gcm"}})),
            "shadowsocks"
        );
        assert_eq!(
            inbound_proto_name(&serde_json::json!({"proxySettings": {}})),
            "inbound"
        );
    }

    #[test]
    fn vmess_security_type_normalization() {
        assert_eq!(vmess_security_type(Some("aes-128-gcm")), "AES128_GCM");
        // proto 枚举名（下划线）归一化后命中
        assert_eq!(vmess_security_type(Some("AES128_GCM")), "AES128_GCM");
        assert_eq!(
            vmess_security_type(Some("chacha20-poly1305")),
            "CHACHA20_POLY1305"
        );
        // 未知/None 走架构默认，仅断言落在两种合法值之一
        let fallback = vmess_security_type(None);
        assert!(fallback == "AES128_GCM" || fallback == "CHACHA20_POLY1305");
        let unknown = vmess_security_type(Some("some-future-cipher"));
        assert!(unknown == "AES128_GCM" || unknown == "CHACHA20_POLY1305");
    }

    #[test]
    fn read_varint_and_string_fields_by_number() {
        // field1 varint = 42（tag 0x08, value 0x2a）
        assert_eq!(read_varint_field(&[0x08, 0x2a], 1), Some(42));
        // field2 string "hi"（tag 0x12, len 2）
        let buf = [0x12, 0x02, b'h', b'i'];
        assert_eq!(read_string_field(&buf, 2), Some("hi".to_string()));

        // 混合字段：field1=42、field2="hi"，按号读取
        let mut mixed = Vec::new();
        mixed.extend_from_slice(&[0x08, 0x2a]);
        mixed.extend_from_slice(&[0x12, 0x02, b'h', b'i']);
        assert_eq!(read_varint_field(&mixed, 1), Some(42));
        assert_eq!(read_string_field(&mixed, 2), Some("hi".to_string()));

        // 缺失字段
        assert_eq!(read_varint_field(&[0x08, 0x2a], 9), None);
        // 截断报文
        assert_eq!(read_varint_field(&[0x08], 1), None);
        assert_eq!(read_string_field(&[0x12, 0x02, b'h'], 2), None);
    }

    #[test]
    fn stat_message_encodes_name_and_value_fields() {
        // field1 string "user"（tag 0x0a, len 4），field2 varint 42（tag 0x10, 0x2a）。
        assert_eq!(
            stat_message("user", 42),
            vec![0x0a, 0x04, b'u', b's', b'e', b'r', 0x10, 0x2a]
        );
        // 空名与零值。
        assert_eq!(stat_message("", 0), vec![0x0a, 0x00, 0x10, 0x00]);
    }

    #[test]
    fn grpc_frame_prefixes_compressed_flag_and_big_endian_len() {
        assert_eq!(
            grpc_frame(&[1, 2, 3]),
            vec![0x00, 0x00, 0x00, 0x00, 0x03, 1, 2, 3]
        );
        assert_eq!(grpc_frame(&[]), vec![0x00, 0x00, 0x00, 0x00, 0x00]);
        // 长度 256 按大端编码为 0x00 0x00 0x01 0x00。
        let frame = grpc_frame(&vec![0u8; 256]);
        assert_eq!(&frame[..5], &[0x00, 0x00, 0x00, 0x01, 0x00]);
        assert_eq!(frame.len(), 5 + 256);
    }

    #[test]
    fn decode_stat_round_trips_and_rejects_truncation() {
        let msg = stat_message("user", 42);
        assert_eq!(decode_stat(&msg), Some(("user".to_string(), 42)));
        // 空报文解析为默认 Stat（空名、0 值）。
        assert_eq!(decode_stat(&[]), Some((String::new(), 0)));
        // field1 string 声明长度但报文截断 → None。
        assert_eq!(decode_stat(&[0x0a]), None);
        // 不支持的 wire 类型（wire=3 start group）→ None。
        assert_eq!(decode_stat(&[0x0b]), None);
        // 前置未知 varint 字段（field3=5）被跳过，仍能解析 field1。
        let mut mixed = vec![0x18, 0x05];
        mixed.extend_from_slice(&[0x0a, 0x01, b'a']);
        assert_eq!(decode_stat(&mixed), Some(("a".to_string(), 0)));
    }

    #[test]
    fn field_one_len_detects_embedded_stat_length() {
        assert_eq!(field_one_len(&[0x0a, 0x03, b'a', b'b', b'c']), Some(3));
        assert_eq!(field_one_len(&[0x0a, 0x00]), Some(0));
        // 非 field1 string。
        assert_eq!(field_one_len(&[0x10, 0x01]), None);
        // 声明长度超出报文。
        assert_eq!(field_one_len(&[0x0a, 0x05, b'a']), None);
        // 空报文。
        assert_eq!(field_one_len(&[]), None);
    }

    #[test]
    fn decode_response_extracts_wrapped_stats_from_grpc_frames() {
        // 单个 gRPC 帧：外层 field1 内嵌 Stat。
        let stat = stat_message("user", 42);
        let mut outer = vec![0x0a, stat.len() as u8];
        outer.extend_from_slice(&stat);
        let body = grpc_frame(&outer);
        assert_eq!(decode_response(&body), vec![("user".to_string(), 42)]);

        // 两个帧串联。
        let s1 = stat_message("a", 1);
        let s2 = stat_message("b", 2);
        let mut o1 = vec![0x0a, s1.len() as u8];
        o1.extend_from_slice(&s1);
        let mut o2 = vec![0x0a, s2.len() as u8];
        o2.extend_from_slice(&s2);
        let mut two = grpc_frame(&o1);
        two.extend_from_slice(&grpc_frame(&o2));
        assert_eq!(
            decode_response(&two),
            vec![("a".to_string(), 1), ("b".to_string(), 2)]
        );

        // 空 body 与声明长度不足的截断帧返回空。
        assert!(decode_response(&[]).is_empty());
        let truncated = [0x00, 0x00, 0x00, 0x00, 0x0a, 1, 2];
        assert!(decode_response(&truncated).is_empty());
    }
}
