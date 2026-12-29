use serde::Deserialize;
use std::collections::HashMap;
use std::fs;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    #[serde(default, deserialize_with = "de_null_vec_inbounds")]
    pub inbounds: Vec<Inbound>,
    /// 每个入站的端口列表展开个数（官方 `len(PortList.Ports())`），`None` 表示没写 `port`。
    /// 只有 xdrive 传输的单端口校验用得到；serde 不参与，`load_text` 解码前从原始 JSON 记录。
    #[serde(skip)]
    pub inbound_port_counts: Vec<Option<usize>>,
    #[serde(default, deserialize_with = "de_null_vec_outbounds")]
    pub outbounds: Vec<Outbound>,
    #[serde(default)]
    pub routing: Option<RoutingSettings>,
    #[serde(default)]
    pub dns: Option<DnsSettings>,
    #[serde(default)]
    pub api: Option<ApiSettings>,
    /// v2rayN（以及 v2ray/Xray 用户）把 expvar HTTP 端点写在这里：
    /// `"metrics": { "listen": "127.0.0.1:10085" }`。
    #[serde(default)]
    pub metrics: Option<MetricsSettings>,
    /// 出现 `"stats": {}` 就会启用计数器（计数本身一直在
    /// 记录；这里对齐官方的「必须写 stats」门槛）。
    #[serde(default)]
    pub stats: Option<StatsSettings>,
    #[serde(default)]
    pub policy: Option<PolicySettings>,
    /// `"log": {"loglevel": "debug"}` — 只消费 `loglevel`（官方还接受 access/error/dnsLog，
    /// 这些字段不校验也不落盘，保持兼容即可）。
    #[serde(default)]
    pub log: Option<LogSettings>,
    /// `"observatory": {...}` — 官方在建 app 时 `Build` 不报错，但 `probeInterval` 是
    /// `duration.Duration`，解码期就走 `time.ParseDuration`；保留原始 JSON 好在解码期对齐。
    #[serde(default)]
    pub observatory: Option<serde_json::Value>,
    /// `"burstObservatory": {...}` — `pingConfig` 缺失是 Build 期错误，其余字段同 observatory。
    #[serde(default, rename = "burstObservatory")]
    pub burst_observatory: Option<serde_json::Value>,
    /// `"reverse": {...}` — 已移除特性，只要出现（含空对象）就报错。
    #[serde(default)]
    pub reverse: Option<serde_json::Value>,
    /// `"transport": {...}` — 全局传输配置已移除（官方判据是 `len(Transport) > 0`，
    /// 即空对象放行、有任何键就报）。
    #[serde(default)]
    pub transport: Option<serde_json::Value>,
    /// `"version": {"min": "...", "max": "..."}` — 官方 `app/version` 在建 server 时比较
    /// 核心版本（批次 354）。
    #[serde(default)]
    pub version: Option<serde_json::Value>,
    /// `"fakeDns": {...}` / `[{...}]` — 官方 `FakeDnsPoolMulti`：假地址池，
    /// 由 `dns.servers: ["fakedns"]` 与 `destOverride: ["fakedns"]` 使用。
    #[serde(default, rename = "fakeDns")]
    pub fake_dns: Option<serde_json::Value>,
}

/// 官方 `[]conf.InboundDetourConfig` 等切片字段：`null` 解成 nil slice（空列表），
/// serde 默认会把 `null` 当类型错误，这里统一放行（批次 239）。
fn de_null_vec_inbounds<'de, D>(d: D) -> Result<Vec<Inbound>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // 元素写成 `null` 时官方是 nil 指针（零值），同样放行。
    let v: Option<Vec<Option<Inbound>>> = Option::deserialize(d)?;
    Ok(v.unwrap_or_default()
        .into_iter()
        .map(|x| x.unwrap_or_default())
        .collect())
}

fn de_null_vec_outbounds<'de, D>(d: D) -> Result<Vec<Outbound>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v: Option<Vec<Option<Outbound>>> = Option::deserialize(d)?;
    Ok(v.unwrap_or_default()
        .into_iter()
        .map(|x| x.unwrap_or_default())
        .collect())
}

fn de_null_vec_rules<'de, D>(d: D) -> Result<Vec<RoutingRule>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // `rules: [null]` 时官方 `json.Unmarshal` 把 `null` 解成空规则（随后由 Build 报
    // `neither outboundTag nor balancerTag`），所以这里补成默认规则而不是丢弃。
    let v = Option::<Vec<Option<RoutingRule>>>::deserialize(d)?;
    Ok(v.unwrap_or_default()
        .into_iter()
        .map(|r| r.unwrap_or_default())
        .collect())
}

/// `users: null` / `users: [null]` 都当空处理（官方 `json.Unmarshal` 对 null 是空操作）。
fn de_null_vec_users<'de, D>(d: D) -> Result<Vec<User>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<Vec<Option<User>>>::deserialize(d)?;
    Ok(v.unwrap_or_default().into_iter().flatten().collect())
}

/// 出站 `vnext[].users`：官方是 `[]json.RawMessage`，`null` 解成 nil（长度 0，随后由
/// Build 报成员数文案），`[null]` 保留成空元素（随后报 `common/uuid: invalid UUID: `）。
fn de_vec_user_keep_null<'de, D>(d: D) -> Result<Vec<User>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<Vec<Option<User>>>::deserialize(d)?;
    Ok(v.unwrap_or_default()
        .into_iter()
        .map(|u| u.unwrap_or_default())
        .collect())
}

fn de_null_vec_servers<'de, D>(d: D) -> Result<Vec<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<serde_json::Value>>::deserialize(d)?.unwrap_or_default())
}

/// 官方 `encoding/json` 把 `null` 交给 slice 字段是 no-op（解成 nil，不报错），
/// 元素 `null` 解成零值条目。以下三个 helper 复刻这一行为。
fn de_null_vec_certificates<'de, D>(d: D) -> Result<Vec<TlsCertificate>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // `TlsCertificate` 没有 Default（官方是 `[]*Certificate`）：元素 `null` 在官方
    // Build 期会 nil 解引用 panic，这里直接丢弃。
    Ok(Option::<Vec<Option<TlsCertificate>>>::deserialize(d)?
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect())
}

fn de_null_vec_services<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<Option<String>>>::deserialize(d)?
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

fn de_null_vec_balancers<'de, D>(d: D) -> Result<Vec<Balancer>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<Option<Balancer>>>::deserialize(d)?
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

fn de_null_vec_fallbacks<'de, D>(d: D) -> Result<Vec<Fallback>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<Option<Fallback>>>::deserialize(d)?
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

fn de_null_vec_accounts<'de, D>(d: D) -> Result<Vec<Account>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<Option<Account>>>::deserialize(d)?
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct LogSettings {
    // `jsonspan::normalize_struct_keys` 会把 LOG 段的键规范成官方 pbjson 标签 `logLevel`，
    // 所以 serde 必须同时接受两种写法，否则 `loglevel: debug` 会被丢掉（批次 423）。
    #[serde(default, rename = "loglevel", alias = "logLevel")]
    pub log_level: Option<String>,
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default, rename = "dnsLog")]
    pub dns_log: Option<bool>,
    /// `log.maskAddress`：access / error 行里的 IP 打码（批次 382，官方 `app/log/log.go`）。
    #[serde(default, rename = "maskAddress")]
    pub mask_address: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MetricsSettings {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
}

/// `"stats": {}` —— 实际配置里都是空对象；字段会被接受
/// 但忽略，因此 `{}` 与 `{"stats": {}}` 都能解析。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct StatsSettings {}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct PolicySettings {
    #[serde(default)]
    pub system: Option<SystemPolicySettings>,
    /// `policy.levels."0"`：官方按用户 level 决定是否统计 user 流量/在线。
    #[serde(default, deserialize_with = "de_nullable_levels")]
    pub levels: HashMap<String, LevelPolicySettings>,
}

/// 官方 `map[uint32]*Policy`：map 本身写成 `null` 时是 nil map（等同于没有 levels），
/// 值写成 `null` 时解码成 nil 指针，等同于该层「没有策略」。
fn de_nullable_levels<'de, D>(d: D) -> Result<HashMap<String, LevelPolicySettings>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let m: Option<HashMap<String, Option<LevelPolicySettings>>> = Option::deserialize(d)?;
    Ok(m.unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct LevelPolicySettings {
    // 官方 `bool`：`null` 解成 false（批次 329）
    #[serde(
        default,
        rename = "statsUserUplink",
        deserialize_with = "de_lenient_bool_false"
    )]
    pub stats_user_uplink: bool,
    #[serde(
        default,
        rename = "statsUserDownlink",
        deserialize_with = "de_lenient_bool_false"
    )]
    pub stats_user_downlink: bool,
    #[serde(
        default,
        rename = "statsUserOnline",
        deserialize_with = "de_lenient_bool_false"
    )]
    pub stats_user_online: bool,
    /// 官方 `Timeout.Handshake`（秒）：入站连接从建立到读到首个请求的上限，默认 60。
    #[serde(default)]
    pub handshake: Option<u32>,
    /// 官方 `Timeout.ConnectionIdle`（秒）：连接空闲回收，默认 300。
    #[serde(default, rename = "connIdle")]
    pub conn_idle: Option<u32>,
    /// 官方 `Timeout.UplinkOnly`（秒），默认 1。
    #[serde(default, rename = "uplinkOnly")]
    pub uplink_only: Option<u32>,
    /// 官方 `Timeout.DownlinkOnly`（秒），默认 1。
    #[serde(default, rename = "downlinkOnly")]
    pub downlink_only: Option<u32>,
    /// 官方 `Buffer.PerConnection`（KB），默认 512。
    #[serde(default, rename = "bufferSize")]
    pub buffer_size: Option<i32>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct SystemPolicySettings {
    #[serde(default, rename = "statsInboundUplink")]
    pub stats_inbound_uplink: Option<bool>,
    #[serde(default, rename = "statsInboundDownlink")]
    pub stats_inbound_downlink: Option<bool>,
    #[serde(default, rename = "statsOutboundUplink")]
    pub stats_outbound_uplink: Option<bool>,
    #[serde(default, rename = "statsOutboundDownlink")]
    pub stats_outbound_downlink: Option<bool>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ApiSettings {
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default, deserialize_with = "de_null_vec_services")]
    pub services: Vec<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct DnsSettings {
    #[serde(default, deserialize_with = "de_null_vec_servers")]
    pub servers: Vec<serde_json::Value>,
    #[serde(default, rename = "queryStrategy")]
    pub query_strategy: Option<String>,
    /// `dns.hosts`：静态解析表（批次 338）。官方 `HostsWrapper` 是
    /// `map[string]*HostAddress`，值可以是字符串或字符串数组。
    #[serde(default)]
    pub hosts: Option<serde_json::Value>,
    /// 批次 339：关掉（或「命中规则就关掉」）服务器兜底查询。
    #[serde(default, rename = "disableFallback")]
    pub disable_fallback: bool,
    #[serde(default, rename = "disableFallbackIfMatch")]
    pub disable_fallback_if_match: bool,
    /// `dns.useSystemHosts`：把 `/etc/hosts` 也并进静态表（批次 340）。
    #[serde(default, rename = "useSystemHosts")]
    pub use_system_hosts: bool,
    /// `dns.enableParallelQuery`：并发查所有 server（批次 341）。
    #[serde(default, rename = "enableParallelQuery")]
    pub enable_parallel_query: bool,
    /// `dns.clientIp`：查询上游时带上的 EDNS0 Client Subnet（批次 343）。
    #[serde(default, rename = "clientIp")]
    pub client_ip: Option<String>,
    /// `dns.disableCache`：整体关掉 DNS 缓存（批次 347）。
    #[serde(default, rename = "disableCache")]
    pub disable_cache: bool,
    /// `dns.serveStale` / `dns.serveExpiredTTL`：过期记录还能继续用多久（批次 348）。
    #[serde(default, rename = "serveStale")]
    pub serve_stale: bool,
    #[serde(default, rename = "serveExpiredTTL")]
    pub serve_expired_ttl: u32,
    /// `dns.script`：Lua 脚本（官方 26.11.9 用 gopher-lua，脚本路径必须 `.lua`）。
    /// rxray 只做 Build 期互斥校验与脚本路径解析/可读，脚本体不执行（批次 351）。
    #[serde(default, rename = "script")]
    pub script: Option<String>,
    /// `dns.tag`：没有写 `servers[].tag` 的 client 都继承它（批次 349）。
    #[serde(default)]
    pub tag: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct RoutingSettings {
    /// `routing.script`：Lua 脚本路径（必须 `.lua`）。官方要求它与 `rules` /
    /// `domainStrategy` 互斥，配了就完全由脚本决定出站。
    #[serde(default, rename = "script")]
    pub script: Option<String>,
    #[serde(default, rename = "domainStrategy")]
    pub domain_strategy: Option<String>,
    #[serde(default, deserialize_with = "de_null_vec_rules")]
    pub rules: Vec<RoutingRule>,
    #[serde(default, deserialize_with = "de_null_vec_balancers")]
    pub balancers: Vec<Balancer>,
}

/// 官方 `routing.balancers[]` 条目：规则可以指定 `balancerTag`，
/// 再由选中的 selector 列表决定哪些出站可以服务它。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct Balancer {
    #[serde(default)]
    pub tag: String,
    #[serde(default, deserialize_with = "de_string_list")]
    pub selector: Vec<String>,
    #[serde(default)]
    pub strategy: Option<BalancerStrategy>,
    /// 官方 `BalancerConfig.FallbackTag`：非空时即使策略是 ""/"random"/"roundRobin"
    /// 也需要 observatory（`app/router` 的 `needsObserver`）。
    #[serde(
        default,
        rename = "fallbackTag",
        deserialize_with = "de_lenient_string"
    )]
    pub fallback_tag: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct BalancerStrategy {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// `leastLoad` 的参数，官方按 `strategyLeastLoadConfig` 结构体逐字段解码，
    /// 错误串里带 `strategyLeastLoadConfig.<字段>` 路径，所以原样保留。
    #[serde(default)]
    pub settings: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct RoutingRule {
    /// 官方 `RouterRule.Type` 是 string，但 rules 在官方是 `[]jsontext.Value`：
    /// 非字符串的 `type` 只是「无效类型」，不报解码错误，最终走 `no effective fields`。
    #[serde(default, rename = "type", deserialize_with = "de_lenient_string")]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    pub domain: Vec<String>,
    /// 官方 `RawFieldRule.Domains`：非空时**覆盖** `domain`（批次 344）。
    #[serde(default, deserialize_with = "de_string_list")]
    pub domains: Vec<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    pub ip: Vec<String>,
    /// 官方 `PortRange`：数字或 `"a-b"` 字符串都合法。
    #[serde(default, deserialize_with = "de_port_range")]
    pub port: Option<String>,
    /// 官方 `*StringList`：字符串或字符串数组，多个网络按「任一命中」匹配。
    #[serde(default, deserialize_with = "de_string_list")]
    pub network: Vec<String>,
    #[serde(
        default,
        rename = "inboundTag",
        deserialize_with = "de_opt_string_list"
    )]
    pub inbound_tag: Option<Vec<String>>,
    /// 官方 `RawFieldRule.Source`：string list（批次 285 补齐，此前未建模导致 `no effective fields` 误报）。
    #[serde(default, deserialize_with = "de_string_list")]
    pub source: Vec<String>,
    /// 官方 `RawFieldRule.LocalIP`：本条连接在入站侧的本地地址，走 `ParseIPRules`
    /// （`geoip:`/`!` 都支持，批次 346）。
    #[serde(default, rename = "localIP", deserialize_with = "de_string_list")]
    pub local_ip: Vec<String>,
    /// 官方 `RawFieldRule.LocalPort`：入站侧本地端口，`PortList`（数字 / `"a-b"` / 逗号段）。
    #[serde(default, rename = "localPort", deserialize_with = "de_port_range")]
    pub local_port: Option<String>,
    /// 官方 `RawFieldRule.SourceIP`：非空时覆盖 `source`（批次 344）。
    #[serde(default, rename = "sourceIP", deserialize_with = "de_string_list")]
    pub source_ip: Vec<String>,
    /// 官方 `RawFieldRule.User`：string list（按 email 匹配）。
    #[serde(default, deserialize_with = "de_string_list")]
    pub user: Vec<String>,
    /// 官方 `RawFieldRule.Protocol`：string list（入站协议名匹配）。
    #[serde(default, deserialize_with = "de_string_list")]
    pub protocol: Vec<String>,
    /// 官方 `RawFieldRule.Process`：string list，按「来源地址:端口」查到的进程匹配
    /// （`app/router/condition.go` 的 `ProcessNameMatcher`）。
    #[serde(default, deserialize_with = "de_string_list")]
    pub process: Vec<String>,
    /// 官方 `RawFieldRule.LocalOS`：string list，比较 `runtime.GOOS`（大小写不敏感）。
    #[serde(default, rename = "localOS", deserialize_with = "de_string_list")]
    pub local_os: Vec<String>,
    /// 非字符串的 tag 由 `rules_build_error` 在解码前按官方 `invalid router rule` 报；
    /// 走到 serde 时一律当缺省（避免 Rust 侧文案泄漏）。
    #[serde(
        default,
        rename = "outboundTag",
        deserialize_with = "de_lenient_string"
    )]
    pub outbound_tag: Option<String>,
    #[serde(
        default,
        rename = "balancerTag",
        deserialize_with = "de_lenient_string"
    )]
    pub balancer_tag: Option<String>,
    /// 官方 `RawFieldRule.RuleTag`：命中该规则时 dispatcher 打
    /// `Hit route rule: [<ruleTag>] so taking detour [...]`（批次 440）。
    #[serde(default, rename = "ruleTag", deserialize_with = "de_lenient_string")]
    pub rule_tag: Option<String>,
    /// 官方 `RawFieldRule.Attrs`：`map[string]string`（值允许 null，视为空串；
    /// 非字符串值由 `rules_build_error` 在解码前按 `invalid field rule` 报）。
    #[serde(default, deserialize_with = "de_attrs")]
    pub attrs: std::collections::BTreeMap<String, Option<String>>,
    /// 官方 `RawFieldRule.webhook`（`conf.WebhookRuleConfig`）：命中该规则时
    /// 把连接事件 POST 到这个 URL。
    #[serde(default)]
    pub webhook: Option<WebhookRule>,
}

/// 官方 `conf.WebhookRuleConfig`。`URL` 没有 json tag，Go 的 `encoding/json`
/// 按字段名忽略大小写匹配，所以 `url` / `URL` 都认。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct WebhookRule {
    #[serde(default, alias = "URL")]
    pub url: String,
    #[serde(default, deserialize_with = "de_lenient_u32")]
    pub deduplication: Option<u32>,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
}

fn de_attrs<'de, D>(d: D) -> Result<std::collections::BTreeMap<String, Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        Option::<std::collections::BTreeMap<String, Option<String>>>::deserialize(d)?
            .unwrap_or_default(),
    )
}

/// 官方的「string list」字段：单个字符串或字符串数组都合法（`domain`/`ip`/`network`）。
fn de_string_list<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        One(String),
        /// `null` 元素按空串（官方 `StringList`，批次 325）
        Many(Vec<Option<String>>),
    }
    Ok(match Option::<List>::deserialize(d)? {
        None => Vec::new(),
        Some(List::One(s)) => vec![s],
        Some(List::Many(v)) => v.into_iter().map(|s| s.unwrap_or_default()).collect(),
    })
}

/// freedom `finalRules[].ip` 专用：对非字符串元素宽容丢弃，类型/语法错由 jsonspan
/// 的 freedom 段按官方文案补报（与 `de_string_list` 的严格语义分开，避免影响路由规则）。
fn de_string_list_lenient<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::String(s)) => vec![s],
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .filter_map(|it| match it {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Null => Some(String::new()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    })
}

/// `null` → 空串（官方 `string` 字段对 `null` 解成零值，批次 326）。
fn de_string_or_empty<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

fn de_opt_string_list<'de, D>(d: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        One(String),
        /// `null` 元素按空串（官方 `StringList`，批次 329）
        Many(Vec<Option<String>>),
    }
    Ok(match Option::<List>::deserialize(d)? {
        None => None,
        Some(List::One(s)) => Some(vec![s]),
        Some(List::Many(v)) => Some(v.into_iter().map(|s| s.unwrap_or_default()).collect()),
    })
}

/// 任意 JSON → `Option<String>`：字符串保留，`null` 与其它类型都当缺省（官方在解码期
/// 对 `null` 就是零值，非字符串则另有 Build 期校验，见 `jsonspan::rules_build_error`）。
fn de_lenient_any<'de, D>(d: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(serde_json::Value::deserialize(d)?))
}

/// `null` → false（官方 `bool` 字段对 null 的零值语义，批次 329）。
fn de_lenient_bool_false<'de, D>(d: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(d)?.unwrap_or(false))
}

fn de_lenient_bool<'de, D>(d: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::Bool(b) => Some(b),
        serde_json::Value::Number(_) => Some(true),
        _ => None,
    })
}

/// 官方 `FinalRule.BlockDelay` 是 `*Int32Range`：`2147483647`、`"30-90"` 都合法。
/// 这里把数字按十进制原文收成字符串，交给 `parse_delay` 解析。
fn de_lenient_duration_text<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        other => Some(other.to_string()),
    })
}

fn de_lenient_string<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    })
}

/// 入站 `settings.network` 显式写成空数组时的哨兵值。官方 `NetworkList.Build`
/// 对空数组返回空列表，`dokodemo-door` 建 server 期因此报 `no network specified`；
/// 而「缺省」和「空字符串 / 只含空串的数组」都落官方默认 `TCP`，必须区分开。
pub(crate) const NETWORK_EMPTY_ARRAY: &str = "\u{0}network-empty-array";

/// 入站 `settings.network`：`StringList`（字符串或字符串数组）。这里把「显式空数组」
/// 折成 [`NETWORK_EMPTY_ARRAY`] 哨兵，其余非字符串形态沿用宽松丢弃（由 `jsonspan` 报解码期文案）。
fn de_inbound_network<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(serde_json::Value::Array(items)) => {
            if items.is_empty() {
                Some(NETWORK_EMPTY_ARRAY.to_string())
            } else {
                let list: Vec<String> = items
                    .into_iter()
                    .filter_map(|x| match x {
                        serde_json::Value::String(s) => Some(s),
                        _ => None,
                    })
                    .collect();
                Some(list.join(","))
            }
        }
        _ => None,
    })
}

/// 宽松版 `u32`：非无符号整数一律丢成 `None`，由 `jsonspan` 报官方解码期文案。
/// 保留「键存在但值为 null」：`Option<Value>` 会把 null 折成 None（批次 328）。
fn de_present_value<'de, D>(d: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(serde_json::Value::deserialize(d)?))
}

/// `uint64` 字段收到 null 时按 0（Go 的 encoding/json 语义）。
fn de_lenient_u64<'de, D>(d: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<u64>::deserialize(d)?.unwrap_or_default())
}

/// 宽松 `uint16`：非无符号数字或越界一律不当场报错（`None`），交给 `jsonspan`
/// 的字段检查按官方 `json: cannot unmarshal number -1 into … of type uint16` 报。
fn de_lenient_final_rules<'de, D>(d: D) -> Result<Option<Vec<FinalRule>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    match v {
        Some(serde_json::Value::Array(items)) => {
            let parsed: Vec<FinalRule> = serde_json::from_value(serde_json::Value::Array(items))
                .map_err(serde::de::Error::custom)?;
            Ok(Some(parsed))
        }
        _ => Ok(None),
    }
}

fn de_lenient_u16<'de, D>(d: D) -> Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        _ => None,
    })
}

/// 宽松 `int32`：与官方一致，负数合法、越界与非整数丢成 `None`，交给 `jsonspan`
/// 按 `json: cannot unmarshal number … of type int32` 报（解码期不先炸）。
fn de_lenient_i32<'de, D>(d: D) -> Result<Option<i32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n.as_i64().and_then(|x| i32::try_from(x).ok()),
        _ => None,
    })
}

fn de_lenient_u32<'de, D>(d: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        _ => None,
    })
}

/// 宽松版 `[]string`：非数组丢成空，元素非字符串跳过。
fn de_lenient_string_list<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        // Go 的 `json.Unmarshal` 把 `null` 解到 `string` 当零值空串（no-op），
        // 元素因此保留在列表里并要求后续校验报错（例如 tun 的
        // `unknown autoSystemWfpBlockLeak value: `）。非字符串的其它类型由
        // `jsonspan` 在预检阶段按 Go 的 `cannot unmarshal ...` 报警，这里跳过。
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .filter_map(|x| match x {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Null => Some(String::new()),
                _ => None,
            })
            .collect(),
        // 官方 `infra/conf.StringList.UnmarshalJSON` 也接受单个字符串，按 `,` 拆成
        // 列表（空串会得到一个空元素，随后由各字段的校验报错，例如 sniffing 的
        // `unknown protocol: `）。
        Some(serde_json::Value::String(s)) => s.split(',').map(str::to_string).collect(),
        _ => Vec::new(),
    })
}

/// 宽松版 `map[string]string`：非对象丢成空，值非字符串跳过。
/// 官方 `map[string]string`：值出现 `null` 时按空串（批次 327）。
/// 与 [`de_lenient_string_list`] 同语义，但保留「字段缺省 / 显式 null」的
/// `None`，供 `Option<Vec<String>>` 字段（如证书的 `certificate`）使用。
fn de_lenient_string_list_opt<'de, D>(d: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(items)) => Some(
            items
                .into_iter()
                .filter_map(|x| match x {
                    serde_json::Value::String(s) => Some(s),
                    serde_json::Value::Null => Some(String::new()),
                    _ => None,
                })
                .collect(),
        ),
        Some(serde_json::Value::String(s)) => Some(s.split(',').map(str::to_string).collect()),
        Some(_) => Some(Vec::new()),
    })
}

fn de_lenient_str_map<'de, D>(
    d: D,
) -> Result<Option<std::collections::HashMap<String, String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<std::collections::HashMap<String, Option<String>>>::deserialize(d)?;
    Ok(raw.map(|m| {
        m.into_iter()
            .map(|(k, v)| (k, v.unwrap_or_default()))
            .collect()
    }))
}

fn de_lenient_map<'de, D>(d: D) -> Result<std::collections::HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Object(m)) => m
            .into_iter()
            .filter_map(|(k, x)| x.as_str().map(|s| (k, s.to_string())))
            .collect(),
        _ => Default::default(),
    })
}

/// 宽松版 `happyEyeballs`：对象且能解析才保留，其余交给 `jsonspan` 报官方文案。
fn de_lenient_happy<'de, D>(d: D) -> Result<Option<HappyEyeballs>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(x @ serde_json::Value::Object(_)) => serde_json::from_value(x).ok(),
        _ => None,
    })
}

/// 宽松版 `[]*CustomSockoptConfig`：非数组丢成空，元素非对象跳过。
fn de_lenient_custom_vec<'de, D>(d: D) -> Result<Vec<CustomSockopt>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .filter_map(|x| {
                // 批次 471：官方 `CustomSockoptConfig` 字段匹配大小写不敏感（k1 全大写、k2 混合大小写）。
                // 规范化层 `jsonspan::normalize_struct_keys` 已递归把元素键小写化；这里在解码期再兜底：
                // 先把元素对象的键统一成 ASCII 小写再进 serde，避免绕过规范化时精确匹配 + `.ok()`
                // 把大写键元素静默丢成空串（`type` 经 `rename` 匹配小写 `type`）。
                let normalized = match x {
                    serde_json::Value::Object(mut m) => {
                        let keys: Vec<String> = m.keys().cloned().collect();
                        for k in keys {
                            if let Some(val) = m.remove(&k) {
                                let lk = k.to_ascii_lowercase();
                                m.entry(lk).or_insert(val);
                            }
                        }
                        serde_json::Value::Object(m)
                    }
                    other => other,
                };
                serde_json::from_value::<CustomSockopt>(normalized).ok()
            })
            .collect(),
        _ => Vec::new(),
    })
}

/// 宽松版 `writeBuffer`：非对象丢成 `None`。
fn de_lenient_buffer<'de, D>(d: D) -> Result<Option<KcpBufferSize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(x @ serde_json::Value::Object(_)) => serde_json::from_value(x).ok(),
        _ => None,
    })
}

/// 宽松版 `i32` / `i64`：非整数丢成 `None`。
/// 宽松版 `bool`（非 `Option`）：非布尔一律当 `false`。
fn de_lenient_bool_plain<'de, D>(d: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(de_lenient_bool(d)?.unwrap_or(false))
}

/// `u16` 字段的宽松解码：`null` → 0。
fn de_lenient_u16_zero<'de, D>(d: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().map(|x| x as u16).unwrap_or(0),
        _ => 0,
    })
}

/// `String` 字段的宽松解码：`null` → 空串。
fn de_lenient_string_zero<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::String(s)) => s,
        _ => String::new(),
    })
}

/// `i32` 字段的宽松解码：`null` → 0，数字按 i32 截断（类型错误已在 `jsonspan` 预检）。
fn de_lenient_i32_zero<'de, D>(d: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(de_lenient_i32(d)?.unwrap_or(0))
}

fn de_lenient_i64<'de, D>(d: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|x| i64::try_from(x).ok())),
        _ => None,
    })
}

/// 宽松版 `warp`：对象且能解析才保留。
fn de_lenient_warp<'de, D>(d: D) -> Result<Option<MasqueWarpSettings>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(x @ serde_json::Value::Object(_)) => serde_json::from_value(x).ok(),
        _ => None,
    })
}

/// 入站端口的宽松解码：取首段首端口，非法形态已在 `inbound_port_error` 拦截。
/// 官方 `PortList.Ports()` 的长度：数字 0 因为 `if number != 0` 不追加区间（0 个端口），
/// 字符串形态每个条目都进 `PortRange`（`"0"` 也展开出 1 个端口）。
fn port_count_of(v: &serde_json::Value) -> usize {
    match v {
        serde_json::Value::Number(n) => {
            if n.as_u64().map(|x| x != 0).unwrap_or(false) {
                1
            } else {
                0
            }
        }
        serde_json::Value::String(s) => {
            let mut total = 0usize;
            for part in s.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                match p.split_once('-') {
                    Some((a, b)) => {
                        let from = a.trim().parse::<u32>().unwrap_or(0);
                        let to = b.trim().parse::<u32>().unwrap_or(0);
                        if to >= from {
                            total += (to - from + 1) as usize;
                        }
                    }
                    None => {
                        // 官方 `parseIntPort`：走 JSON 解码，`null` 对非指针是 no-op，
                        // 解出 0 并落成 `Range{0,0}`，所以 `"port":"null"` 也算 1 个。
                        if p.parse::<u32>().is_ok() || p.eq_ignore_ascii_case("null") {
                            total += 1;
                        }
                    }
                }
            }
            total
        }
        _ => 0,
    }
}

fn de_opt_inbound_port<'de, D>(d: D) -> Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => None,
        serde_json::Value::Number(n) => Some(n.as_u64().map(|v| v.min(65535) as u16).unwrap_or(0)),
        serde_json::Value::String(s) => {
            let seg = s.split(',').next().unwrap_or("");
            Some(
                seg.split('-')
                    .next()
                    .unwrap_or("")
                    .parse::<u16>()
                    .unwrap_or(0),
            )
        }
        _ => None,
    })
}

/// 官方 `PortRange`：`53`、`"53"`、`"1000-2000"` 都合法，数字转成十进制字符串。
fn de_port_range<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct SniffingCfg {
    #[serde(default, deserialize_with = "de_lenient_bool_plain")]
    pub enabled: bool,
    #[serde(
        default,
        rename = "destOverride",
        deserialize_with = "de_lenient_string_list"
    )]
    pub dest_override: Vec<String>,
    #[serde(
        default,
        rename = "domainsExcluded",
        deserialize_with = "de_lenient_string_list"
    )]
    pub domains_excluded: Vec<String>,
    #[serde(
        default,
        rename = "ipsExcluded",
        deserialize_with = "de_lenient_string_list"
    )]
    pub ips_excluded: Vec<String>,
    #[serde(
        default,
        rename = "metadataOnly",
        deserialize_with = "de_lenient_bool_plain"
    )]
    pub metadata_only: bool,
    #[serde(
        default,
        rename = "routeOnly",
        deserialize_with = "de_lenient_bool_plain"
    )]
    pub route_only: bool,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Inbound {
    #[serde(default)]
    pub tag: Option<String>,
    /// 官方 `SniffingConfig`：这里只做配置期校验与结构承载；真正的嗅探在
    /// `app/dispatch.rs` 的分发路径上做（TCP 先 `peek` 首包认 HTTP/TLS，UDP 侧只认 QUIC），
    /// 命中 `destOverride` 后覆盖路由用的目标。
    #[serde(default)]
    pub sniffing: Option<SniffingCfg>,
    #[serde(default)]
    pub protocol: String,
    pub listen: Option<String>,
    /// 官方 `*PortList`：数字 / `"53"` / `"1000-2000,3000"` 都合法，`null` 是 nil。
    /// 非法形态由 `jsonspan::inbound_port_error` 在解码前按官方文案拦截，这里只兜底。
    #[serde(default, deserialize_with = "de_opt_inbound_port")]
    pub port: Option<u16>,

    pub settings: Option<InSettings>,
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<StreamSettings>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct InSettings {
    /// VLESS 入站的 `settings.flow`（官方只认 `""` 与 `xtls-rprx-vision`）。
    #[serde(default)]
    pub flow: Option<String>,
    /// VLESS 入站的 `settings.decryption`（官方要求 `none`，或 `mlkem768x25519plus.` 的尾串）。
    #[serde(default)]
    pub decryption: Option<String>,
    /// VLESS 入站 `settings.xorMode`（0 native / 1 xorpub / 2 random）。
    #[serde(default, rename = "xorMode")]
    pub xor_mode: Option<u32>,
    /// VLESS 入站 `settings.secondsFrom` / `secondsTo`（ticket 有效期区间）。
    #[serde(default, rename = "secondsFrom")]
    pub seconds_from: Option<i64>,
    #[serde(default, rename = "secondsTo")]
    pub seconds_to: Option<i64>,
    /// VLESS 入站 `settings.padding`。
    #[serde(default)]
    pub padding: Option<String>,
    /// `protocol: hysteria` 入站：官方 `HysteriaServerConfig.version`（只认 2）。
    #[serde(default, deserialize_with = "de_lenient_i32")]
    pub version: Option<i32>,
    /// VLESS 入站的 TLS fallback：非 VLESS 的 TLS 客户端会被中继到这里。
    #[serde(default, deserialize_with = "de_null_vec_fallbacks")]
    pub fallbacks: Vec<Fallback>,
    /// shadowsocks 入站：加密方法名（`method`）与 `password`。
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// 官方 `ShadowsocksServerConfig.{Email,Level}`：单密码形态下的账号标识
    /// （多用户形态取 `clients[i].email/level`）。
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default, rename = "level")]
    pub level: Option<u32>,
    /// 官方 `clients []UserConfig`：`null` 解成 nil（随后由各协议 Build 报用户态错误）。
    #[serde(default, deserialize_with = "de_vec_user_keep_null")]
    pub clients: Vec<User>,
    /// masque 入站的 `users[]`（官方 `Clients` 非空时覆盖 `Users`）。
    #[serde(default, deserialize_with = "de_vec_user_keep_null")]
    pub users: Vec<User>,
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub dest: Option<String>,
    /// socks 入站 `settings.auth`（官方 `SocksServerConfig.AuthMethod`：`"noauth"` /
    /// `"password"`，其它值官方 `switch` 落 default 一律当免认证）。它和 `accounts`
    /// 是**独立**的两件事：只配了 `accounts` 但 `auth` 不是 `"password"` 时，官方
    /// 仍然按免认证协商（客户端只提供 0x02 → 回 `0x05 0xff`，实测）。
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub auth: Option<String>,
    /// HTTP 代理入站账号（`{"user": "...", "pass": "..."}`）。
    #[serde(default, deserialize_with = "de_null_vec_accounts")]
    pub accounts: Vec<Account>,
    /// dokodemo-door fixed target；masque 入站是 `[]string` 形式的地址前缀
    /// （官方 `MasqueServerConfig.Address []string`），因此这里用可单可复的 `AddressValue`。
    #[serde(default)]
    pub address: Option<AddressValue>,
    #[serde(default)]
    pub port: Option<u16>,
    /// shadowsocks / dokodemo-door 的 `network` 是 `StringList`（字符串或数组），非字符串时由
    /// `jsonspan` 的 Build 期检查报官方文案；这里只把「显式空数组」保留成哨兵，
    /// 因为官方 dokodemo 建 server 期要靠它报 `no network specified`。
    #[serde(default, deserialize_with = "de_inbound_network")]
    pub network: Option<String>,
    /// 官方 `DokodemoConfig.PortMap map[string]string`：键是本地端口，值是 `host:port`。
    #[serde(default, rename = "portMap")]
    pub port_map: Option<std::collections::HashMap<String, String>>,
    #[serde(default, rename = "followRedirect")]
    pub follow_redirect: Option<bool>,
    #[serde(default)]
    pub udp: Option<bool>,
    /// `tun` inbound: 设备名（官方默认 `xray0`）。
    #[serde(default)]
    pub name: Option<String>,
    /// `tun` inbound: MTU（官方默认 1500）；masque 入站的 `mtu` 是同一语义的小写键。
    #[serde(default, rename = "MTU", alias = "mtu")]
    pub mtu: Option<u32>,
    /// `tun` inbound: 策略级别（官方默认 0）。
    #[serde(default, rename = "userLevel")]
    pub user_level: Option<u32>,
    /// `tun` inbound: 官方 `TunConfig.desc`（缺省 `Wintun`）。
    #[serde(default)]
    pub desc: Option<String>,
    /// `tun` inbound: 官方 `TunConfig.gateway`（`[]string`，本端地址/前缀）。
    /// `null` 官方解成 nil（随后由 Build 期的 `autoSystemDnsToGateway` 检查报），
    /// 元素类型由 `jsonspan` 在解码前按 `TunConfig.<字段>.<i>` 报，这里只做宽松兜底。
    #[serde(default, deserialize_with = "de_lenient_string_list")]
    pub gateway: Vec<String>,
    /// `tun` inbound: 官方 `TunConfig.DNS`（`[]string`，自动写系统 DNS 的候选）。
    #[serde(default, deserialize_with = "de_lenient_string_list")]
    pub dns: Vec<String>,
    /// `tun` inbound: 官方 `TunConfig.autoSystemRoutingTable`。
    #[serde(
        default,
        rename = "autoSystemRoutingTable",
        deserialize_with = "de_lenient_string_list"
    )]
    pub auto_system_routing_table: Vec<String>,
    /// `tun` inbound: 官方 `TunConfig.autoOutboundsInterface`（`*string`）。
    #[serde(default, rename = "autoOutboundsInterface")]
    pub auto_outbounds_interface: Option<String>,
    /// `tun` inbound: 官方 `TunConfig.autoSystemDnsToGateway`。
    #[serde(default, rename = "autoSystemDnsToGateway")]
    pub auto_system_dns_to_gateway: bool,
    /// `tun` inbound: 官方 `TunConfig.autoSystemWfpBlockLeak`（`[]string`）。
    #[serde(
        default,
        rename = "autoSystemWfpBlockLeak",
        deserialize_with = "de_lenient_string_list"
    )]
    pub auto_system_wfp_block_leak: Vec<String>,
    // ---- wireguard inbound（官方 `WireGuardConfig` 的 JSON 视图）----
    /// 本端私钥：64 位 hex 或 base64。类型错由 `jsonspan` 在 detour 阶段报，
    /// 这里只做宽松兜底（否则 serde 会抢先报 `invalid type: map, expected a string`）。
    #[serde(default, rename = "secretKey", deserialize_with = "de_lenient_string")]
    pub secret_key: Option<String>,
    #[serde(default)]
    pub peers: Option<Vec<crate::wireguard_out::WgPeer>>,
    /// WARP 的 3 字节握手扰动；官方 proto 是 `bytes`，JSON 里是 base64/数组。
    #[serde(default)]
    pub reserved: Option<serde_json::Value>,
}

/// `tun` 入站的生效参数（官方 `proxy/tun.Config` 的运行期视图）。
#[derive(Debug, Clone)]
pub struct TunInbound {
    pub name: String,
    pub desc: String,
    pub mtu: u32,
    pub gateway: Vec<String>,
    pub dns: Vec<String>,
    pub user_level: u32,
    pub auto_system_routing_table: Vec<String>,
    pub auto_outbounds_interface: Option<String>,
    pub auto_system_dns_to_gateway: bool,
    pub auto_system_wfp_block_leak: Vec<String>,
}

impl TunInbound {
    /// 官方 `TunConfig.Build`：默认值、WFP 展开、平台约束校验与
    /// `autoOutboundsInterface` 的 `auto` 回填都在这里完成。
    pub fn from_settings(s: &InSettings) -> Result<Self, String> {
        let name = match s.name.clone().filter(|n| !n.is_empty()) {
            Some(n) => n,
            None => available_tun_name().ok_or_else(|| {
                "no available TUN interface name in range utun10-utun1024".to_string()
            })?,
        };
        let mtu = match s.mtu.unwrap_or(0) {
            0 => 1500,
            v => v,
        };
        let leaks = expand_wfp_block_leak(&s.auto_system_wfp_block_leak)?;
        // 官方 `infra/conf/tun.go` 的 Build 期平台校验（Linux 分支）。
        if (cfg!(target_os = "linux") || cfg!(target_os = "freebsd"))
            && s.auto_system_dns_to_gateway
            && s.gateway.is_empty()
        {
            return Err("infra/conf: autoSystemDnsToGateway needs gateway to be set".to_string());
        }
        if cfg!(target_os = "windows") {
            if !leaks.is_empty() && s.auto_system_routing_table.is_empty() {
                return Err(
                    "autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set".to_string(),
                );
            }
            if blocks_system_dns(&leaks) && s.dns.is_empty() {
                return Err(
                    r#"autoSystemWfpBlockLeak "all", "allexceptlan", "dns", "windnsclient", or TCP or UDP port 53, needs dns to be set"#
                        .to_string(),
                );
            }
        }
        let mut auto_outbounds_interface = s.auto_outbounds_interface.clone();
        if !s.auto_system_routing_table.is_empty() && auto_outbounds_interface.is_none() {
            auto_outbounds_interface = Some("auto".to_string());
        }
        Ok(TunInbound {
            name,
            desc: s
                .desc
                .clone()
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| "Wintun".to_string()),
            mtu,
            gateway: s.gateway.clone(),
            dns: s.dns.clone(),
            user_level: s.user_level.unwrap_or(0),
            auto_system_routing_table: s.auto_system_routing_table.clone(),
            auto_outbounds_interface,
            auto_system_dns_to_gateway: s.auto_system_dns_to_gateway,
            auto_system_wfp_block_leak: leaks,
        })
    }
}

/// 官方 `GetAvailableTunName`：在 `utun10`-`utun1024` 里随机挑一个系统里不存在的。
fn available_tun_name() -> Option<String> {
    #[cfg(windows)]
    {
        // Windows 没有 `/sys/class/net`；官方用 net.Interfaces 查重，这里给一个
        // 稳定前缀加随机下标的默认名，Wintun 打开已存在的同名适配器时复用。
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as usize)
            .unwrap_or(0);
        Some(format!("rxray_tun{}", seed % 64))
    }
    #[cfg(not(windows))]
    {
        use std::collections::HashSet;
        let used: HashSet<String> = std::fs::read_dir("/sys/class/net")
            .ok()?
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        // 官方用 crypto/rand；这里取进程内单调种子即可，名字只要求不冲突。
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as usize)
            .unwrap_or(0);
        let count = 1024 - 10 + 1;
        let start = 10 + seed % count;
        for i in 0..count {
            let n = 10 + (start - 10 + i) % count;
            let name = format!("utun{n}");
            if !used.contains(&name) {
                return Some(name);
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WfpLeak {
    prefix: Option<String>,
    name: String,
    low: u16,
    high: u16,
}

impl WfpLeak {
    fn render(&self) -> String {
        let mut s = self.name.clone();
        if self.low != 0 {
            if !s.is_empty() {
                s.push('/');
            }
            s.push_str(&self.low.to_string());
            if self.high != self.low {
                s.push('-');
                s.push_str(&self.high.to_string());
            }
        }
        match &self.prefix {
            None => s,
            Some(p) if p.contains(':') => format!("[{p}]:{s}"),
            Some(p) => format!("{p}:{s}"),
        }
    }

    fn covers(&self, protocol: &str, port: u16) -> bool {
        match self.name.as_str() {
            "all" => true,
            "" => self.low == 0 || (self.low <= port && port <= self.high),
            n => n == protocol && (self.low == 0 || (self.low <= port && port <= self.high)),
        }
    }

    fn blocks_dns(&self) -> bool {
        self.name == "windnsclient" || self.covers("udp", 53) || self.covers("tcp", 53)
    }
}

fn parse_ip_prefix(v: &str) -> Option<String> {
    let (addr, bits) = v.split_once('/')?;
    let ip: std::net::IpAddr = addr.parse().ok()?;
    let bits: u32 = bits.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return None;
    }
    Some(format!("{ip}/{bits}"))
}

/// 官方 `parseLeak`：CIDR、协议/端口、关键字三类；失败返回 `None`。
fn parse_wfp_leak(value: &str) -> Option<WfpLeak> {
    let value = value.to_ascii_lowercase();
    let (cidr, rest, ipv6) = if let Some(v) = value.strip_prefix('[') {
        let (cidr, rest) = v.split_once("]:")?;
        (Some(cidr), rest, true)
    } else if let Some((cidr, rest)) = value.split_once(':') {
        (Some(cidr), rest, false)
    } else {
        (None, value.as_str(), false)
    };
    let prefix = match cidr {
        Some(c) => {
            let p = parse_ip_prefix(c)?;
            let is6 = p.split_once('/').map(|(a, _)| a.contains(':'))?;
            if is6 != ipv6 {
                return None;
            }
            Some(p)
        }
        None => None,
    };
    let (name, ports, has_ports) = match rest.split_once('/') {
        Some((n, p)) => (n, Some(p), true),
        None if matches!(
            rest,
            "tcp"
                | "udp"
                | "dns"
                | "windnsclient"
                | "misconfigtun"
                | "all"
                | "allexceptlan"
                | "icmp"
        ) =>
        {
            (rest, None, false)
        }
        // 裸端口（"53" / "10-20"）等价于 TCP+UDP 的这些端口。
        None => ("", Some(rest), false),
    };
    let mut leak = WfpLeak {
        prefix,
        name: name.to_string(),
        low: 0,
        high: 0,
    };
    match name {
        "tcp" | "udp" => {
            if !has_ports {
                return Some(leak);
            }
        }
        "dns" | "windnsclient" | "misconfigtun" | "all" | "allexceptlan" | "icmp" => {
            return (!has_ports).then_some(leak);
        }
        _ => {
            if has_ports {
                return None;
            }
        }
    }
    let port_text = ports?;
    let (low, high) = match port_text.split_once('-') {
        Some((l, h)) => (l.parse::<u16>().ok()?, h.parse::<u16>().ok()?),
        None => (port_text.parse::<u16>().ok()?, 0),
    };
    if low == 0 || (high != 0 && high < low) {
        return None;
    }
    let high = if high == 0 { low } else { high };
    if !leak.name.is_empty() && low == 1 && high == 65535 {
        return Some(leak);
    }
    leak.low = low;
    leak.high = high;
    Some(leak)
}

/// 官方 `ExpandWfpBlockLeak`：小写、去重、`dns`/`allexceptlan` 展开成
/// 53/853/windnsclient，端口归一。
fn expand_wfp_block_leak(values: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |l: WfpLeak| {
        let v = l.render();
        if !out.contains(&v) {
            out.push(v);
        }
    };
    for raw in values {
        let l = parse_wfp_leak(raw)
            .ok_or_else(|| format!("proxy/tun: unknown autoSystemWfpBlockLeak value: {raw}"))?;
        if l.name != "dns" {
            add(l.clone());
        }
        if l.name == "dns" || l.name == "allexceptlan" {
            for dns in ["53", "853", "windnsclient"] {
                let mut d = parse_wfp_leak(dns).expect("static leak");
                d.prefix = l.prefix.clone();
                add(d);
            }
        }
    }
    Ok(out)
}

fn blocks_system_dns(leaks: &[String]) -> bool {
    leaks
        .iter()
        .any(|v| parse_wfp_leak(v).map(|l| l.blocks_dns()).unwrap_or(false))
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Account {
    /// 官方 `socksServerConfig.Account` 里 `Username`/`Password` 都是 string：
    /// `null` 解成空串（Build 期再报 `User/pass cannot be empty`）。
    #[serde(default, deserialize_with = "de_lenient_string_zero")]
    pub user: String,
    #[serde(default, deserialize_with = "de_lenient_string_zero")]
    pub pass: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Outbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub protocol: String,
    /// 官方 `OutboundDetourConfig.SendThrough`：`origin`/`srcip`/IP 字面量/CIDR。
    #[serde(default, rename = "sendThrough")]
    pub send_through: Option<String>,
    /// 官方 `OutboundDetourConfig.TargetStrategy`（白名单校验在 Build 期）。
    #[serde(default, rename = "targetStrategy")]
    pub target_strategy: Option<String>,
    /// 官方 `OutboundDetourConfig.ProxySettings`：26.11.9 已移除，非 nil 直接报错。
    #[serde(default, rename = "proxySettings")]
    pub proxy_settings: Option<serde_json::Value>,
    pub settings: Option<OutSettings>,
    #[serde(rename = "streamSettings")]
    pub stream_settings: Option<StreamSettings>,
    /// v26.12.22：顶层 `mux` 只剩「存在即提示已失效」的作用。官方把它解到
    /// `json.RawMessage`（不做任何字段校验），所以这里也按原样存 `Value`。
    pub mux: Option<serde_json::Value>,
}

/// 官方 26.12.22 `infra/conf.MultiplexConfig`：出站 `settings.multiplex`。
///
/// 与 26.11 的顶层 `mux` 完全不是一套语义：这里是「连接池」参数，
/// `maxInnerConns`/`xudpMaxInnerConns` 决定每条载波最多承载多少内层连接，
/// 两者都为 0 表示不启用 mux（`NormalizeConfig` 返回 nil）。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct MultiplexCfg {
    #[serde(default, rename = "maxInnerConns")]
    pub max_inner_conns: Option<i32>,
    #[serde(default, rename = "xudpMaxInnerConns")]
    pub xudp_max_inner_conns: Option<i32>,
    #[serde(
        default,
        rename = "xudpProxyUDP443",
        deserialize_with = "de_lenient_string"
    )]
    pub xudp_proxy_udp_443: Option<String>,
    #[serde(default, rename = "maxReuseTimes")]
    pub max_reuse_times: Option<i32>,
    #[serde(default, rename = "xudpMaxReuseTimes")]
    pub xudp_max_reuse_times: Option<i32>,
}

impl MultiplexCfg {
    /// `NormalizeConfig` 的校验部分（默认值归一在调用方做）。
    pub fn check(&self) -> Result<(), String> {
        let neg = |v: Option<i32>| v.map(|x| x < 0).unwrap_or(false);
        if neg(self.max_inner_conns)
            || neg(self.xudp_max_inner_conns)
            || neg(self.max_reuse_times)
            || neg(self.xudp_max_reuse_times)
        {
            return Err(
                "multiplex \"maxInnerConns\", \"xudpMaxInnerConns\", \"maxReuseTimes\" and \"xudpMaxReuseTimes\" must be non-negative"
                    .to_string(),
            );
        }
        match self.xudp_proxy_udp_443.as_deref().unwrap_or("") {
            "" | "reject" | "allow" | "skip" => Ok(()),
            v => Err(format!("unknown \"xudpProxyUDP443\": {v}")),
        }
    }

    /// `NormalizeConfig` 之后的 TCP 池上限；`None` 表示不开 TCP mux。
    pub fn tcp_inner_conns(&self) -> Option<i32> {
        let v = self.max_inner_conns.unwrap_or(0);
        if v > 0 {
            Some(v)
        } else {
            None
        }
    }

    /// UDP（XUDP）池上限；`None` 表示不开 UDP mux。
    pub fn udp_inner_conns(&self) -> Option<i32> {
        let v = self.xudp_max_inner_conns.unwrap_or(0);
        if v > 0 {
            Some(v)
        } else {
            None
        }
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct OutSettings {
    pub vnext: Option<Vec<VNext>>,
    /// `masque` 出站：`remoteDNS`（隧道内解析用的上游 DNS 地址）。
    #[serde(default, rename = "remoteDNS")]
    pub remote_dns: Option<Vec<String>>,
    /// `hysteria` outbound: `version`（官方只认 2）。
    #[serde(default)]
    pub version: Option<i32>,
    /// trojan 出站：`{"servers": [{"address", "port", "password"}]}`。
    #[serde(default)]
    pub servers: Option<Vec<TrojanServer>>,
    /// freedom 出站：把所有直连流量改发到这个 `host:port`。
    #[serde(default)]
    pub redirect: Option<String>,
    /// socks / http 出站：单个代理端点 + 可选账号密码。
    /// vless/vmess 也有官方支持的「扁平写法」（v2rayN 生成的就是这种）：
    /// `{"address","port","id","flow","encryption"}`，与 `vnext` 等价。
    /// 类型是字符串（socks/http/dns 单地址）或数组（wireguard 多地址）。
    #[serde(default)]
    pub address: Option<AddressValue>,
    #[serde(default, deserialize_with = "de_lenient_u16")]
    pub port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub pass: Option<String>,
    /// 扁平 vless/vmess：用户 id（UUID）。
    #[serde(default)]
    pub id: Option<String>,
    /// 扁平 vless：`flow`（如 `xtls-rprx-vision`）。
    #[serde(default)]
    pub flow: Option<String>,
    /// vless/vmess 出站：26.12.22 的 `settings.multiplex`（连接池参数）。
    #[serde(default)]
    pub multiplex: Option<MultiplexCfg>,
    /// 扁平 vless 出站：`testpre`（官方 `uint32`，xdrive 场景在 `validateXDrive` 里判 0）。
    #[serde(default)]
    pub testpre: Option<u32>,
    /// 扁平 vless 出站：`testseed`（官方 `[]uint32`）。
    #[serde(default)]
    pub testseed: Option<Vec<u32>>,
    /// 扁平 vless/vmess：`encryption`（vless outbound 为 `none`）。
    #[serde(default)]
    pub encryption: Option<String>,
    /// 扁平 ss/trojan 出站：`password`（官方 `ShadowsocksClientConfig`/`TrojanClientConfig`）。
    /// masque 出站也读同名键，但官方对它**不做类型校验**（`password: 1` / `{}` / `[]`
    /// 都能过 -test，dump 原样回显），所以这里宽松解码，类型错由 `jsonspan` 按协议补报。
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub password: Option<String>,
    /// 扁平 shadowsocks 出站：`method`（cipher）。
    #[serde(default)]
    pub method: Option<String>,
    /// VLESS 出站：`reverse.tag`。带上它就是反向代理的 bridge 端，
    /// 主动向远端建立反向通道，并在本地表现为一个入口（官方 `vless_reverse.md`）。
    #[serde(default)]
    pub reverse: Option<ReverseCfg>,
    /// loopback 出站：以该入站 tag 重新进入路由。
    #[serde(default, rename = "inboundTag")]
    pub inbound_tag: Option<String>,
    /// blackhole 出站：关闭连接前先发送的字节数。
    #[serde(default)]
    pub response: Option<BlackholeResponse>,
    /// freedom 出站：末段放行 / 阻断规则，按顺序匹配。
    ///
    /// 官方 `FreedomConfig.FinalRules` 是 `[]*FreedomFirewallConfig`，但它只在
    /// protocol 命中 freedom 的 Build 期才被解码——`protocol` 为未知值时官方根本
    /// 不碰 `settings`，直接报 `unknown config id`。所以这里对非数组值宽容落 None，
    /// 由 `jsonspan` 的 freedom 段按官方文案补报。
    #[serde(
        default,
        rename = "finalRules",
        deserialize_with = "de_lenient_final_rules"
    )]
    pub final_rules: Option<Vec<FinalRule>>,
    /// freedom 出站：26.12.22 起 `finalRules` 的新名字（`finalRules` 仍可用但弃用）。
    /// 两者同时出现时官方用 `firewall`。
    #[serde(
        default,
        rename = "firewall",
        deserialize_with = "de_lenient_final_rules"
    )]
    pub firewall: Option<Vec<FinalRule>>,
    /// freedom outbound: 已移除的 `ipsBlocked`（Build 期打迁移 warning）。
    #[serde(default, rename = "ipsBlocked")]
    pub ips_blocked: Option<serde_json::Value>,
    /// freedom outbound: `targetStrategy`（优先于 `domainStrategy`）。
    #[serde(default, rename = "targetStrategy")]
    pub target_strategy: Option<String>,
    /// freedom outbound: 已弃用的 `fragment`（Build 期打弃用 warning 并校验，见 9-41）。
    #[serde(default)]
    pub fragment: Option<FreedomFragment>,
    /// freedom outbound: 已移除的 `noise`（Build 期报 removed feature 错误）。
    #[serde(default)]
    pub noise: Option<serde_json::Value>,
    /// freedom outbound: `noises`（Build 期打弃用 warning 并逐个 `ParseNoise`）。
    #[serde(default)]
    pub noises: Option<Vec<FreedomNoise>>,
    /// freedom outbound: `proxyProtocol`（官方只接受 1..=2，其余静默忽略）。
    #[serde(default, rename = "proxyProtocol")]
    pub proxy_protocol: Option<i64>,
    /// `dns` outbound：旧式 `rewriteNetwork` / `rewriteAddress` / `rewritePort`
    /// （官方 Build 把它们当作 `network` / `address` / `port` 的默认值）。
    #[serde(default, rename = "rewriteNetwork")]
    pub rewrite_network: Option<String>,
    #[serde(default, rename = "rewriteAddress")]
    pub rewrite_address: Option<AddressValue>,
    #[serde(default, rename = "rewritePort")]
    pub rewrite_port: Option<u16>,
    /// `dns` 出站：`userLevel`（uint32）。
    #[serde(default, rename = "userLevel")]
    pub user_level: Option<u32>,
    /// `dns` outbound：上游网络（`tcp` / `udp`），缺省跟随来源。
    /// 只有 dns 出站认这个键（且严格：数字报 `DNSOutboundConfig.network of type conf.Network`，
    /// 由 `jsonspan` 补报）；freedom / hysteria / shadowsocks 等官方结构体没有它，写什么都忽略。
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub network: Option<String>,
    /// `dns` outbound：非 A/AAAA 查询的处理方式，官方取值 `reject`（缺省）/`drop`/`skip`。
    #[serde(default, rename = "nonIPQuery")]
    pub non_ip_query: Option<String>,
    /// `dns` outbound：命中即结束会话的查询类型（数字，如 28 = AAAA）。
    #[serde(default, rename = "blockTypes")]
    pub block_types: Option<Vec<i32>>,
    /// `dns` outbound：新式 `rules`（与 legacy `nonIPQuery`/`blockTypes` 互斥）。
    #[serde(default, rename = "rules")]
    pub rules: Option<serde_json::Value>,
    /// `dns` outbound 空闲超时（秒）；官方取 `policy.levels[*].connIdle`
    /// （rxray 已在 9-13 支持 `policy.levels`），这里同时接受扩展键，缺省 300s。
    #[serde(default)]
    pub timeout: Option<u64>,

    // ---- wireguard outbound（官方 `WireGuardConfig` 的 JSON 视图）----
    /// 本端私钥：64 位 hex 或 base64。
    #[serde(default, rename = "secretKey")]
    pub secret_key: Option<String>,
    #[serde(default)]
    pub peers: Option<Vec<crate::wireguard_out::WgPeer>>,
    #[serde(default)]
    pub mtu: Option<i32>,
    /// 官方 `FreedomConfig` / `WireGuardConfig` 都**没有**这个字段，写什么都被忽略，
    /// 因此宽松解码（类型错由 `jsonspan` 按协议补报）。
    #[serde(default, rename = "workers", deserialize_with = "de_lenient_i32")]
    pub workers: Option<i32>,
    /// WARP 的 3 字节握手扰动；官方 proto 是 `bytes`，JSON 里是 base64/数组。
    #[serde(default)]
    pub reserved: Option<serde_json::Value>,
    /// freedom 出站严格取 string（`FreedomConfig.domainStrategy`，类型错由 `jsonspan` 报）；
    /// wireguard 官方结构体没有这个字段，写数字也不报错，故此处宽松解码。
    #[serde(
        default,
        rename = "domainStrategy",
        deserialize_with = "de_lenient_string"
    )]
    pub domain_strategy: Option<String>,
    /// 官方用它切到内核 TUN；rxray 只有用户态 netstack，接受但忽略。
    #[serde(default, rename = "noKernelTun")]
    pub no_kernel_tun: Option<bool>,
}

/// 官方 `Int32Range`：JSON 里既可以是 `{"from":n,"to":n}`，也可以是 `"n"` / `"n-m"` 字符串
/// （`ParseRangeString` 同时支持负数）。
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum IntRange {
    Str(String),
    Int(i64),
    Pair { from: i64, to: i64 },
    Any(serde_json::Value),
}

/// 官方 `infra/conf.Fragment`（freedom outbound 的旧式分片）。
#[derive(Debug, Clone, Deserialize, Default)]
pub struct FreedomFragment {
    #[serde(default)]
    pub packets: Option<String>,
    #[serde(default)]
    pub length: Option<IntRange>,
    #[serde(default)]
    pub interval: Option<IntRange>,
    #[serde(default, rename = "maxSplit")]
    pub max_split: Option<IntRange>,
}

/// 官方 `infra/conf.Noise`（freedom outbound 的 `noises[]`）。
#[derive(Debug, Clone, Deserialize, Default)]
pub struct FreedomNoise {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub packet: Option<String>,
    #[serde(default)]
    pub delay: Option<IntRange>,
    #[serde(default, rename = "applyTo")]
    pub apply_to: Option<String>,
}

/// `address` 既可能是单个字符串（socks/http/dns outbound），也可能是数组（wireguard）。
///
/// 解码刻意放宽：元素类型不对时官方是在 Build 期（detour/handler）报
/// `cannot unmarshal … of type string`，而 `untagged` 会在解码期抛
/// `data did not match any variant`，阶段和文案都不对；非字符串元素在这里丢掉，
/// 由 `jsonspan` 按官方文案报错。
#[derive(Debug, Clone)]
pub enum AddressValue {
    One(String),
    Many(Vec<String>),
}

impl<'de> serde::Deserialize<'de> for AddressValue {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v = Option::<serde_json::Value>::deserialize(d)?;
        Ok(match v {
            Some(serde_json::Value::String(s)) => AddressValue::One(s),
            Some(serde_json::Value::Array(items)) => AddressValue::Many(
                items
                    .into_iter()
                    .filter_map(|x| match x {
                        serde_json::Value::String(s) => Some(s),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => AddressValue::One(String::new()),
        })
    }
}

impl AddressValue {
    /// 全部地址（数组场景逐个返回，单地址只有一个）。
    pub fn all(&self) -> Vec<String> {
        match self {
            AddressValue::One(s) => vec![s.clone()],
            AddressValue::Many(v) => v.clone(),
        }
    }

    /// 单地址场景取字符串；数组取第一个；缺省为空串。
    pub fn text_or_empty(&self) -> String {
        self.text().unwrap_or_default()
    }

    /// 取第一个地址（单地址 outbound 用）。
    pub fn text(&self) -> Option<String> {
        match self {
            AddressValue::One(s) => Some(s.clone()),
            AddressValue::Many(v) => v.first().cloned(),
        }
    }

    pub fn list(&self) -> Vec<String> {
        match self {
            AddressValue::One(s) => vec![s.clone()],
            AddressValue::Many(v) => v.clone(),
        }
    }
}

/// 一条 `freedom.settings.finalRules` 条目。写出的条件必须全部命中。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FinalRule {
    #[serde(default)]
    pub action: Option<String>,
    /// "tcp" | "udp" | "tcp,udp" | ["tcp", "udp"]。
    #[serde(default)]
    pub network: Option<NetworkSpec>,
    /// number | string, same syntax as routing `port` ("53,443", "1000-2000").
    #[serde(default)]
    pub port: Option<PortSpec>,
    /// 官方 `*StringList`：单个字符串或字符串数组都合法（`null` 元素按空串）。
    /// 语法同路由 `ip`（`geoip:*` / `ext:*` 同样走 geodata 解析）。
    /// 非字符串元素宽容丢弃：官方只在 freedom 的 Build 期报
    /// `unknown format of a string list: [...]`，protocol 未知时根本不碰 settings。
    #[serde(default, deserialize_with = "de_string_list_lenient")]
    pub ip: Vec<String>,
    /// "30" | "30-90"：黑洞多少秒后再关闭连接。
    #[serde(
        default,
        rename = "blockDelay",
        deserialize_with = "de_lenient_duration_text"
    )]
    pub block_delay: Option<String>,
    /// 官方 `*Int32Range`：只在 block 规则里合法，值本身在 json 层解析（这里只判是否给出）。
    #[serde(default)]
    pub delay: Option<serde_json::Value>,
    /// 官方 `string`：同样只在 block 规则里合法。
    #[serde(default, rename = "logLevel")]
    pub log_level: Option<String>,
    /// 官方 `*FreedomReplyConfig`：同样只在 block 规则里合法。
    /// 非对象值宽容落 `None`，类型错由 `jsonspan` 按官方文案补报。
    #[serde(default, deserialize_with = "de_lenient_reply")]
    pub reply: Option<FreedomReply>,
}

/// 官方 `infra/conf.FreedomReplyConfig`：块规则命中后回给客户端的内容。
#[derive(Debug, Clone, Deserialize, Default)]
pub struct FreedomReply {
    /// `none` / `http` / `custom`（大小写不敏感），缺省按 `none`。
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// `type: "custom"` 时必须是标准 base64（`StdEncoding`）。
    #[serde(default, rename = "customResponseData")]
    pub custom_response_data: Option<String>,
}

/// `reply` 只在对象时解析；其它形态留给 `jsonspan` 报
/// `json: cannot unmarshal <x> into Go struct field FreedomConfig.<key>.<i>.reply of type conf.FreedomReplyConfig`。
fn de_lenient_reply<'de, D>(d: D) -> Result<Option<FreedomReply>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    match v {
        Some(serde_json::Value::Object(_)) => serde_json::from_value::<FreedomReply>(v.unwrap())
            .map(Some)
            .map_err(serde::de::Error::custom),
        _ => Ok(None),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum NetworkSpec {
    One(String),
    Many(Vec<String>),
}

impl NetworkSpec {
    pub fn all(&self) -> Vec<&str> {
        match self {
            NetworkSpec::One(s) => s
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect(),
            NetworkSpec::Many(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    /// 官方 `PortList` 的数字形式走 `uint32`（70000 也放行，截断为 Port）
    One(u32),
    Text(String),
}

impl PortSpec {
    pub fn text(&self) -> String {
        match self {
            PortSpec::One(n) => n.to_string(),
            PortSpec::Text(s) => s.clone(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct BlackholeResponse {
    /// `"none"`（静默关闭）或 `"http"`（返回 HTTP 403 页面）或 `"custom"`。
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// `custom` 响应体：官方 base64 解码，失败报 `failed to decode custom response data: …`。
    #[serde(default, rename = "customResponseData")]
    pub custom_response_data: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Fallback {
    /// 官方 `VLessInboundFallback.Dest` 是 `json.RawMessage`：数字按端口处理并归一化成
    /// `localhost:<port>`，字符串原样保留（`infra/conf/vless.go`）。
    #[serde(default, deserialize_with = "de_fallback_dest")]
    pub dest: String,
    /// 官方 `VLessInboundFallback.Xver` 是 `uint64`；>2 在 build 期报
    /// `invalid PROXY protocol version`，类型错在 detour 层报（见 jsonspan）。
    #[serde(default, deserialize_with = "de_lenient_u64")]
    pub xver: u64,
    #[serde(default)]
    pub path: Option<String>,
    /// 官方 `VLessInboundFallback.Type`：显式给出时（`unix` / `tcp` / `serve` …）就不再
    /// 按 `dest` 推断，`dest` 缺失也放行（官方只判 `Type == ""`）。
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

fn de_fallback_dest<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(d)?;
    // 非法值不在解码期报：官方 `Dest` 是 `json.RawMessage`，`Build` 期统一报
    // `VLESS fallbacks: please fill in a valid value for every "dest"`（见 jsonspan）。
    Ok(match v {
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(p) if p <= 65535 => format!("localhost:{p}"),
            _ => String::new(),
        },
        serde_json::Value::String(s) => s,
        _ => String::new(),
    })
}

#[derive(Debug, Deserialize, Clone)]
pub struct TrojanServer {
    /// 字段全部按官方 `Build` 期的顺序校验：servers 数量 → address → port →
    /// password → method/flow，所以这里保留缺省值让校验函数自己报官方文案。
    #[serde(default, alias = "ADDRESS", alias = "Address")]
    pub address: Option<String>,
    #[serde(default, alias = "PORT", alias = "Port")]
    pub port: Option<u16>,
    #[serde(default, alias = "PASSWORD", alias = "Password")]
    pub password: Option<String>,
    /// shadowsocks 出站：与 `password` 搭配的加密方法名。
    #[serde(default, alias = "METHOD", alias = "Method")]
    pub method: Option<String>,
    /// socks/http outbound 的 `servers[].users`（官方 `SocksRemoteConfig/HTTPRemoteConfig`）。
    /// 官方在 `Build` 里逐元素 `json.Unmarshal`，`null` 元素是空操作，这里同样放开
    /// `users: null` 与 `users: [null]`（批次 359）。
    #[serde(default, deserialize_with = "de_null_vec_users")]
    pub users: Vec<User>,
    /// trojan outbound：`flow` 在 26.11.9 已移除（官方报 `Flow for Trojan` removed）。
    #[serde(default)]
    pub flow: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct VNext {
    /// 官方 `Address *Address`：缺省为 nil，由 `Build` 报 `"address" is not set`。
    #[serde(default, alias = "ADDRESS", alias = "Address")]
    pub address: Option<String>,
    /// 官方 `uint16`；`null` 解成 0（批次 333）
    #[serde(
        default,
        deserialize_with = "de_lenient_u16_zero",
        alias = "PORT",
        alias = "Port"
    )]
    pub port: u16,
    #[serde(
        default,
        deserialize_with = "de_vec_user_keep_null",
        alias = "USERS",
        alias = "Users"
    )]
    pub users: Vec<User>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct User {
    /// 官方 `string`；`null` 解成空串（随后由 Build 报 `common/uuid: invalid UUID: `）
    #[serde(
        default,
        deserialize_with = "de_lenient_string_zero",
        alias = "ID",
        alias = "Id"
    )]
    pub id: String,
    /// masque 入站的 `users[]`：官方以 `email` 作为账号标识，`pass` 作为密码。
    #[serde(default, alias = "EMAIL", alias = "Email")]
    pub email: Option<String>,
    /// socks/http 出站 `servers[].users[]` 的用户名（官方 `SocksAccount.username`，
    /// JSON 键是 `user`；与 vless 的 `id`、masque 的 `email` 区分）。
    #[serde(default, alias = "USER", alias = "User")]
    pub user: Option<String>,
    #[serde(default, alias = "PASS", alias = "Pass")]
    pub pass: Option<String>,
    #[serde(default, rename = "level", alias = "LEVEL", alias = "Level")]
    pub level: Option<u32>,
    /// trojan 入站客户端用 `password` 而不是 `id`。
    #[serde(default, alias = "PASSWORD", alias = "Password")]
    pub password: Option<String>,
    /// shadowsocks 用户级 `method`（官方 `ShadowsocksUserConfig.Cipher`）：非 2022 的
    /// 多用户形态要求它是合法 cipher，2022 多用户形态要求它为空。
    #[serde(default, rename = "method", alias = "METHOD", alias = "Method")]
    pub cipher: Option<String>,
    /// hysteria 协议入站/出站的账号口令（官方 `proxy/hysteria.Account.auth`）。
    #[serde(default, alias = "AUTH", alias = "Auth")]
    pub auth: Option<String>,
    #[serde(
        default,
        deserialize_with = "de_string_or_empty",
        alias = "FLOW",
        alias = "Flow"
    )]
    #[allow(dead_code)]
    pub flow: String,
    /// vmess 用户：body 加密（`auto` / `none` / `aes-128-gcm` / `chacha20-poly1305`）。
    #[serde(default, alias = "SECURITY", alias = "Security")]
    pub security: Option<String>,
    /// 为兼容性接受；仅 AEAD 的构建会忽略 alterId。
    /// 官方 26.11.9 已弃用 `alterId`：任何 JSON 形态都静默忽略（批次 333）
    #[serde(default, rename = "alterId", alias = "ALTERID", alias = "AlterId")]
    #[allow(dead_code)]
    pub alter_id: Option<serde_json::Value>,
    /// vmess `experiments`（官方 `TestsEnabled`）：`AuthenticatedLength` 等。
    #[serde(default, alias = "EXPERIMENTS", alias = "Experiments")]
    pub experiments: Option<String>,
    /// vless 出站 users：`encryption`（`none` 或 `mlkem768x25519plus.` 的尾串）。
    #[serde(default, alias = "ENCRYPTION", alias = "Encryption")]
    pub encryption: Option<String>,
    /// vless 出站 users：`xorMode`（0 native / 1 xorpub / 2 random）。
    #[serde(default, rename = "xorMode", alias = "XORMODE", alias = "XorMode")]
    pub xor_mode: Option<u32>,
    /// vless 出站 users：`seconds`（0 = 1-RTT，>0 = 允许 0-RTT）。
    #[serde(default, alias = "SECONDS", alias = "Seconds")]
    pub seconds: Option<u32>,
    /// vless 出站 users：`padding`（`"100-111-1111.75-0-111"`）。
    #[serde(default, alias = "PADDING", alias = "Padding")]
    pub padding: Option<String>,
    /// vless 入站 client 的 `reverse`（官方 `xray.proxy.vless.Reverse`）：带 `tag` 的用户
    /// 才允许建立反向通道（命令 `rvs`），否则官方在 `GetReverse` 里直接拒。
    #[serde(default)]
    pub reverse: Option<ReverseCfg>,
}

#[derive(Debug, Clone, Default)]
pub struct ReverseCfg {
    /// 官方 `Reverse.Tag`：入站侧表现为「一个可路由的出站」。
    pub tag: Option<String>,
    /// 只有出站侧的 reverse 才有 `sniffing`；入站侧带它会报
    /// `VLESS users: inbound's "reverse" can't have "sniffing"`（由配置校验拦）。
    pub sniffing: Option<serde_json::Value>,
}

/// Go 的 `encoding/json` 按**大小写不敏感**匹配结构体字段，serde 默认敏感：
/// `{"TAG": "rv"}` 官方认成 `tag`，这里手写解码补上这个差异（类型错已由
/// `jsonspan` 在解码前按官方文案拦，落在这里的只可能是合法形状）。
impl<'de> serde::Deserialize<'de> for ReverseCfg {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde_json::Value;
        let mut out = ReverseCfg::default();
        if let Value::Object(m) = Value::deserialize(d)? {
            for (k, v) in m {
                if k.eq_ignore_ascii_case("tag") {
                    out.tag = match v {
                        Value::String(s) => Some(s),
                        _ => None,
                    };
                } else if k.eq_ignore_ascii_case("sniffing") {
                    out.sniffing = match v {
                        Value::Null => None,
                        other => Some(other),
                    };
                }
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct StreamSettings {
    pub network: Option<String>,
    pub security: Option<String>,
    /// 官方 `internet.StreamConfig.Address/Port`：只有 `downloadSettings` 这类
    /// 「独立下载方向」场景会用到，用来指定下载流自己的对端地址。
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// 官方 `internet.StreamConfig.QuicParams`：masque（h3）等 QUIC 传输的参数。
    /// 与 `finalmask.quicParams` 是两个不同的位置，官方 masque dialer 读的是这里。
    /// 注意官方 `infra/conf.StreamConfig` 里**没有**这个键，所以任何形态（字符串、
    /// 数字、数组、bool）都被 JSON 解码静默忽略，只有对象才当参数读。
    #[serde(
        default,
        rename = "quicParams",
        deserialize_with = "de_opt_object_lenient"
    )]
    pub quic_params: Option<QuicParams>,
    #[serde(rename = "realitySettings")]
    pub reality_settings: Option<RealitySettings>,
    #[serde(rename = "tlsSettings")]
    pub tls_settings: Option<TlsSettings>,
    #[serde(rename = "wsSettings")]
    pub ws_settings: Option<WsSettings>,
    #[serde(rename = "httpupgradeSettings")]
    pub httpupgrade_settings: Option<WsSettings>,
    /// 官方 `StreamConfig` 同时认 `xhttpSettings` 与 `splithttpSettings`（同一个结构）。
    #[serde(rename = "xhttpSettings", alias = "splithttpSettings")]
    pub xhttp_settings: Option<XhttpSettings>,
    #[serde(rename = "grpcSettings")]
    pub grpc_settings: Option<GrpcSettings>,
    #[serde(rename = "kcpSettings")]
    pub kcp_settings: Option<KcpSettings>,
    #[serde(default)]
    pub sockopt: Option<Sockopt>,
    /// 官方 `tcpSettings` / `rawSettings`（同一个 `TCPConfig`）：目前只认
    /// `header.type`，用于在 `-test` 阶段显式拒绝未实现的混淆头。
    #[serde(default, rename = "tcpSettings", alias = "rawSettings")]
    pub tcp_settings: Option<TcpSettings>,
    /// 官方 `finalmask`：`tcp` / `udp` 的报文级 mask 链 + QUIC 参数。
    /// rxray 还没有实现任何 mask，因此非空即显式拒绝（不静默忽略，否则等同
    /// 「配置说加了伪装、实际裸奔」）。
    #[serde(default)]
    pub finalmask: Option<FinalMaskSettings>,
    /// 官方 `hysteriaSettings`（`transport/internet/hysteria.Config`）：客户端用它带 `auth`。
    #[serde(default, rename = "hysteriaSettings")]
    pub hysteria_settings: Option<HysteriaStreamSettings>,
    /// 官方 `masqueSettings`（`transport/internet/masque.Config`）。
    #[serde(default, rename = "masqueSettings")]
    pub masque_settings: Option<MasqueStreamSettings>,
    /// 官方 `xdriveSettings`（`transport/internet/xdrive.Config`）：把 VLESS 流放进网盘文件。
    #[serde(default, rename = "xdriveSettings")]
    pub xdrive_settings: Option<XdriveSettings>,
}

/// `xdriveSettings`：官方只在 `Build` 里按 `service` 分派校验（批次 282）。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct XdriveSettings {
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub service: Option<String>,
    /// `google-drive` 需要恰好三个：ClientID、ClientSecret、RefreshToken。
    #[serde(default, deserialize_with = "de_lenient_string_list")]
    pub secrets: Vec<String>,
    // Go 的字段匹配不区分大小写：`remotefolder` / `RemoteFolder` 都命中 `remoteFolder`。
    #[serde(
        default,
        rename = "remoteFolder",
        alias = "remotefolder",
        alias = "RemoteFolder",
        alias = "REMOTEFOLDER",
        deserialize_with = "de_lenient_string"
    )]
    pub remote_folder: Option<String>,
    #[serde(default, deserialize_with = "de_lenient_any")]
    pub s3: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "de_lenient_any")]
    pub template: Option<serde_json::Value>,
    /// 官方 `Config.segment_bytes`：单个分片字节数（默认 512 KiB，上限 16 MiB）。
    #[serde(default, rename = "segmentBytes", deserialize_with = "de_lenient_u32")]
    pub segment_bytes: Option<u32>,
    #[serde(
        default,
        rename = "flushIntervalMs",
        deserialize_with = "de_lenient_u32"
    )]
    pub flush_interval_ms: Option<u32>,
    #[serde(
        default,
        rename = "pollIntervalMs",
        deserialize_with = "de_lenient_u32"
    )]
    pub poll_interval_ms: Option<u32>,
    #[serde(
        default,
        rename = "maxPollIntervalMs",
        deserialize_with = "de_lenient_u32"
    )]
    pub max_poll_interval_ms: Option<u32>,
    #[serde(default, rename = "eagerWindowMs", deserialize_with = "de_lenient_u32")]
    pub eager_window_ms: Option<u32>,
    #[serde(default, rename = "holeTimeoutMs", deserialize_with = "de_lenient_u32")]
    pub hole_timeout_ms: Option<u32>,
    #[serde(
        default,
        rename = "sessionTtlSeconds",
        deserialize_with = "de_lenient_u32"
    )]
    pub session_ttl_seconds: Option<u32>,
    #[serde(default, deserialize_with = "de_lenient_u32")]
    pub concurrency: Option<u32>,
}

/// `masqueSettings`：官方 `MasqueConfig` 的 JSON 字段（`warp` 单列，本步显式不实现）。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct MasqueStreamSettings {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub pass: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "de_lenient_str_map")]
    pub headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default, deserialize_with = "de_lenient_warp")]
    pub warp: Option<MasqueWarpSettings>,
    /// 是否接受自签名/不受信任的证书，默认 `true`（masque 常用来对接自建服务端）。
    /// 显式写 `"allowSelfSigned": false` 时按 `pinnedPeerCertSha256` 校验，缺 pin 就拒绝。
    #[serde(default, rename = "allowSelfSigned")]
    pub allow_self_signed: Option<bool>,
    /// 官方 `transport/internet/masque.Config.xmux`。真实生效的只有 `hKeepAlivePeriod`（h2）；
    /// `hMaxReusableSecs` 是 30–50 分钟量级的上限（不可观测），`hMaxRequestTimes` 官方在
    /// masque 路径上从不递减计数、实际不生效，详见 `masque.rs` 的解析处注释。
    #[serde(default)]
    pub xmux: Option<MasqueXmuxSettings>,
}

/// 官方 `Int32Range` 的 JSON 写法：`123` 或字符串 `"100-200"`（`infra/conf/common.go:316-332`）。
/// 官方**不接受** `{from,to}` 对象，这里也不接受，避免配置期口径漂移。
#[derive(Debug, Clone, Copy)]
pub struct XmuxIntRange {
    pub from: i64,
    pub to: i64,
}

impl<'de> serde::Deserialize<'de> for XmuxIntRange {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        match range_from_json(&v) {
            // 官方 `ensureOrder()`：From 取小、To 取大
            Some((a, b)) => Ok(XmuxIntRange {
                from: a.min(b) as i32 as i64,
                to: a.max(b) as i32 as i64,
            }),
            None => Err(serde::de::Error::custom(INVALID_INT_RANGE)),
        }
    }
}

impl XmuxIntRange {
    pub fn bounds(&self, _def_from: i64, _def_to: i64) -> Result<(i64, i64), String> {
        let (a, b) = (self.from, self.to);
        Ok((a.min(b), a.max(b)))
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MasqueXmuxSettings {
    /// h2 保活周期（秒）。官方语义：0/缺省 → 默认 45s；正数 → 该值；负数 → 关闭保活。
    #[serde(default, rename = "hKeepAlivePeriod")]
    pub h_keep_alive_period: Option<i64>,
    /// 官方 `xmux.hMaxRequestTimes`（默认 600–900）：一条 h2 连接最多承载多少次请求。
    #[serde(default, rename = "hMaxRequestTimes")]
    pub h_max_request_times: Option<XmuxIntRange>,
    /// 官方 `xmux.hMaxReusableSecs`（默认 1800–3000）：一条 h2 连接最长可复用多少秒。
    #[serde(default, rename = "hMaxReusableSecs")]
    pub h_max_reusable_secs: Option<XmuxIntRange>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MasqueWarpSettings {
    #[serde(default, rename = "privateKey")]
    pub private_key: Option<String>,
    #[serde(default, rename = "publicKey")]
    pub public_key: Option<String>,
    #[serde(default, deserialize_with = "de_string_vec_null_empty")]
    pub address: Option<Vec<String>>,
}

/// 官方 `Address []string`：`null` 元素解成空串（Go 对 `string` 字段的零值语义），
/// 之后由 Build 期的地址解析报 `invalid "address" in "warp": `。
fn de_string_vec_null_empty<'de, D>(d: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                match it {
                    serde_json::Value::Null => out.push(String::new()),
                    serde_json::Value::String(s) => out.push(s),
                    other => return Err(serde::de::Error::custom(other.to_string())),
                }
            }
            Some(out)
        }
        Some(other) => return Err(serde::de::Error::custom(other.to_string())),
    })
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct HysteriaStreamSettings {
    #[serde(default, deserialize_with = "de_lenient_i32")]
    pub version: Option<i32>,
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub auth: Option<String>,
    #[serde(
        default,
        rename = "udpIdleTimeout",
        deserialize_with = "de_lenient_i64"
    )]
    pub udp_idle_timeout: Option<i64>,
    /// 服务端伪装（官方 `Masquerade`，`HysteriaConfig.Build` 原样透传，不做校验）。
    #[serde(default)]
    pub masquerade: Option<Masquerade>,
}

/// 官方 `infra/conf.Masquerade`：`type` 取 `proxy` / `file` / `string`，其余字段按类型使用。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct Masquerade {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default, rename = "url")]
    pub url: Option<String>,
    #[serde(default, rename = "rewriteHost")]
    pub rewrite_host: Option<bool>,
    #[serde(default, rename = "xForwarded")]
    pub x_forwarded: Option<bool>,
    #[serde(default)]
    pub insecure: Option<bool>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "de_lenient_str_map")]
    pub headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default, rename = "statusCode")]
    pub status_code: Option<i32>,
}

impl HysteriaStreamSettings {
    /// 官方 `HysteriaConfig.Build`：`version` 必须为 2；`udpIdleTimeout` 只能是 0
    /// （缺省按 60）或 2..=600。官方对 masquerade 不校验。
    pub fn validate(&self) -> Result<(), String> {
        if self.version.unwrap_or(0) != 2 {
            return Err("version != 2".to_string());
        }
        if let Some(t) = self.udp_idle_timeout {
            if t != 0 && !(2..=600).contains(&t) {
                return Err("UdpIdleTimeout must be between 2 and 600".to_string());
            }
        }
        Ok(())
    }
}

/// `streamSettings.sockopt`：出站拨号与入站接受时的套接字级开关。
/// 未知 / 不支持的值静默回落到默认值。
/// `tcpSettings` / `rawSettings`：只解析 `header`（官方还可配 `acceptProxyProtocol`）。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct TcpSettings {
    #[serde(default)]
    pub header: Option<TcpHeader>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct TcpHeader {
    /// `none`（缺省）/ `http` / `srambled` / `dns`…官方按 type 分派。
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub request: Option<serde_json::Value>,
}

/// 官方 `FinalMask.Tcp/Udp` 是**值数组** `[]Mask`：元素写 `null` 解成零值 `Mask{}`，
/// 到 Build 期才报 `failed to build mask with type  > unknown config id: `。
fn de_mask_entries<'de, D>(d: D) -> Result<Vec<MaskEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // 官方 `FinalMask.TCP/UDP` 是 slice：`null` 解成 nil（不报错、dump 时省略），
    // 数组里的 `null` 元素解成零值条目。
    let raw: Option<Vec<Option<MaskEntry>>> = Option::deserialize(d)?;
    Ok(raw
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

/// 官方 `FinalMask`：`{"tcp":[{type,settings}], "udp":[...], "quicParams":{}}`。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct FinalMaskSettings {
    #[serde(default, deserialize_with = "de_mask_entries")]
    pub tcp: Vec<MaskEntry>,
    #[serde(default, deserialize_with = "de_mask_entries")]
    pub udp: Vec<MaskEntry>,
    #[serde(default, rename = "quicParams")]
    pub quic_params: Option<QuicParams>,
}

/// 「只认对象」的宽松反序列化：非对象（字符串/数字/数组/bool/null）一律当缺省。
/// 官方 JSON 解码遇到 struct 字段不支持的形态会报错，但官方结构体里根本没有该键时
/// 是静默忽略——这个 helper 用于复刻后者。
fn de_opt_object_lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let v: serde_json::Value = serde::Deserialize::deserialize(d)?;
    if !v.is_object() {
        return Ok(None);
    }
    Ok(serde_json::from_value(v).ok())
}

/// 官方 `infra/conf.QuicParamsConfig`：只保留拥塞控制相关字段，其余（窗口/超时/
/// GSO 等）官方也接受，rxray 暂不消费但必须能解析，否则会误判成未知字段。
fn de_opt_string_lenient<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v: serde_json::Value = serde::Deserialize::deserialize(d)?;
    Ok(v.as_str().map(|s| s.to_string()))
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct QuicParams {
    /// 官方对 `congestion` 不做形态校验（number/bool 一律放行，批次 256）。
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    pub congestion: Option<String>,
    /// 官方 `QuicParamsConfig` 的窗口/超时字段（JSON 名与用户配置一致）。
    #[serde(default, rename = "initStreamReceiveWindow")]
    pub init_stream_receive_window: Option<u64>,
    #[serde(default, rename = "maxStreamReceiveWindow")]
    pub max_stream_receive_window: Option<u64>,
    #[serde(default, rename = "initConnectionReceiveWindow")]
    pub init_conn_receive_window: Option<u64>,
    #[serde(default, rename = "maxConnectionReceiveWindow")]
    pub max_conn_receive_window: Option<u64>,
    #[serde(default, rename = "maxIdleTimeout")]
    pub max_idle_timeout: Option<i64>,
    #[serde(default, rename = "keepAlivePeriod")]
    pub keep_alive_period: Option<i64>,
    #[serde(default, rename = "disablePathMTUDiscovery")]
    pub disable_path_mtu_discovery: Option<bool>,
    #[serde(default, rename = "disableChromeParrot")]
    pub disable_chrome_parrot: Option<bool>,
    #[serde(default, rename = "disableGSO")]
    pub disable_gso: Option<bool>,
    #[serde(default, rename = "maxIncomingStreams")]
    pub max_incoming_streams: Option<i64>,
    #[serde(default, rename = "bbrProfile")]
    pub bbr_profile: Option<String>,
    #[serde(default, rename = "brutalUp")]
    pub brutal_up: Option<String>,
    #[serde(default, rename = "brutalDown")]
    pub brutal_down: Option<String>,
    #[serde(default, rename = "brutalDisableLossCompensation")]
    pub brutal_disable_loss_compensation: Option<bool>,
    /// 官方 `debug`（开启 BBR/Brutal 调试日志，会 `os.Setenv`），rxray 只解析不生效。
    #[serde(default)]
    pub debug: Option<bool>,
    /// 官方 `disableStatelessReset`，quinn 无对应开关，只解析。
    #[serde(default, rename = "disableStatelessReset")]
    pub disable_stateless_reset: Option<bool>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MaskEntry {
    #[serde(rename = "type", default)]
    pub kind: String,
    /// 原始 `settings`：各 mask 类型自己解释（官方 `Mask.Build` 只把这段交给对应 loader）。
    #[serde(default)]
    pub settings: Option<serde_json::Value>,
}

/// 官方 `customSockopt`（原样透传 `setsockopt(level, opt, value)`，`infra/conf/transport_sockopt.go:12-18`）。
#[derive(Debug, Deserialize, Clone, Default)]
pub struct CustomSockopt {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub opt: String,
    #[serde(default)]
    pub value: String,
    #[serde(default, rename = "type")]
    pub kind: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Sockopt {
    #[serde(default, rename = "tcpFastOpen", deserialize_with = "de_lenient_bool")]
    pub tcp_fast_open: Option<bool>,
    /// 官方 26.11.9 已无 `tcpKeepAlive` 字段（`SocketConfig` 里删掉了），
    /// 传任何类型都被静默忽略；这里保留字段但宽松解析，避免比官方更严（批次 327）。
    #[serde(default, rename = "tcpKeepAlive", deserialize_with = "de_lenient_bool")]
    pub tcp_keep_alive: Option<bool>,
    #[serde(
        default,
        rename = "tcpKeepAliveInterval",
        deserialize_with = "de_lenient_i32"
    )]
    pub tcp_keep_alive_interval: Option<i32>,
    #[serde(
        default,
        rename = "tcpKeepAliveIdle",
        deserialize_with = "de_lenient_i32"
    )]
    pub tcp_keep_alive_idle: Option<i32>,
    #[serde(
        default,
        rename = "tcpUserTimeout",
        deserialize_with = "de_lenient_i32"
    )]
    pub tcp_user_timeout: Option<i32>,
    #[serde(default, rename = "tcpMaxSeg", deserialize_with = "de_lenient_i32")]
    pub tcp_max_seg: Option<i32>,
    /// 官方 JSON 名是 `tcpCongestion`；Go 的 encoding/json 大小写不敏感，所以小写
    /// `tcpcongestion` 官方也认，这里用 alias 同时收下。
    #[serde(
        default,
        rename = "tcpCongestion",
        alias = "tcpcongestion",
        alias = "tcp_congestion",
        deserialize_with = "de_lenient_string"
    )]
    pub tcp_congestion: Option<String>,
    #[serde(
        default,
        rename = "tcpWindowClamp",
        alias = "tcp_window_clamp",
        deserialize_with = "de_lenient_i32"
    )]
    pub tcp_window_clamp: Option<i32>,
    /// 官方是 `int32`（`infra/conf` 的 `SocketConfig.Mark`），负数合法、超过 i32 在解码期报错。
    #[serde(default, deserialize_with = "de_lenient_i32")]
    pub mark: Option<i32>,
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub interface: Option<String>,
    #[serde(default, rename = "acceptProxyProtocol")]
    pub accept_proxy_protocol: Option<bool>,
    #[serde(default, rename = "dialerProxy")]
    pub dialer_proxy: Option<String>,
    #[serde(default, rename = "domainStrategy")]
    pub domain_strategy: Option<String>,
    #[serde(
        default,
        rename = "customSockopt",
        deserialize_with = "de_lenient_custom_vec"
    )]
    pub custom_sockopt: Vec<CustomSockopt>,
    /// 官方 `v6only`，只在**入站**生效（`applyInboundSocketOptions` 设 `IPV6_V6ONLY`）。
    #[serde(default, deserialize_with = "de_lenient_bool")]
    pub v6only: Option<bool>,
    /// 官方 `happyEyeballs`：目标是域名且解析出 ≥2 个 IP 时并发竞速拨号（RFC 8305）。
    #[serde(
        default,
        rename = "happyEyeballs",
        deserialize_with = "de_lenient_happy"
    )]
    pub happy_eyeballs: Option<HappyEyeballs>,
    /// 官方 `addressPortStrategy`：按 SRV/TXT 记录改写目标地址/端口。rxray 只做配置期校验，
    /// 运行期不实现（官方用的是**系统解析器**，本环境改不了 resolv.conf）。
    #[serde(
        default,
        rename = "addressPortStrategy",
        alias = "address_port_strategy"
    )]
    pub address_port_strategy: Option<String>,
    /// 官方 `trustedXForwardedFor`：只有在这些头**确实出现**时才采信 `X-Forwarded-For`，
    /// 用于 ws / httpupgrade / splithttp 入站把真实来源改写成 CDN 上报的地址。
    /// 注意官方内部字段名是 socket 设置里的 `TrustedXForwardedFor`，JSON 是驼峰写法。
    #[serde(
        default,
        rename = "trustedXForwardedFor",
        alias = "trusted_x_forwarded_for",
        deserialize_with = "de_lenient_string_list"
    )]
    pub trusted_x_forwarded_for: Vec<String>,
}

/// 官方 `infra/conf/transport_sockopt.go` 的缺省值：`interleave=1`、
/// `maxConcurrentTry=4`、`tryDelayMs=0`（`tryDelayMs == 0` 表示不竞速）。
#[derive(Debug, Deserialize, Clone)]
pub struct HappyEyeballs {
    #[serde(default, rename = "prioritizeIPv6", alias = "prioritizeIpv6")]
    pub prioritize_ipv6: bool,
    #[serde(default = "he_interleave", rename = "interleave")]
    pub interleave: u32,
    #[serde(default, rename = "tryDelayMs", alias = "try_delay_ms")]
    pub try_delay_ms: u64,
    #[serde(
        default = "he_max_try",
        rename = "maxConcurrentTry",
        alias = "max_concurrent_try"
    )]
    pub max_concurrent_try: u32,
}

fn he_interleave() -> u32 {
    1
}
fn he_max_try() -> u32 {
    4
}

impl HappyEyeballs {
    /// 官方只在 `tryDelayMs != 0 && maxConcurrentTry != 0` 时走 `TcpRaceDial`。
    pub fn races(&self) -> bool {
        self.try_delay_ms != 0 && self.max_concurrent_try != 0
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct KcpBufferSize {
    #[serde(default)]
    pub size: u32,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[allow(dead_code)]
pub struct KcpHeaderConfig {
    #[serde(rename = "type")]
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct KcpSettings {
    #[serde(default, deserialize_with = "de_lenient_u32")]
    pub mtu: Option<u32>,
    #[serde(default, deserialize_with = "de_lenient_u32")]
    pub tti: Option<u32>,
    #[serde(
        rename = "uplinkCapacity",
        default,
        deserialize_with = "de_lenient_u32"
    )]
    pub uplink_capacity: Option<u32>,
    #[serde(
        rename = "downlinkCapacity",
        default,
        deserialize_with = "de_lenient_u32"
    )]
    pub downlink_capacity: Option<u32>,
    #[serde(
        rename = "writeBuffer",
        default,
        deserialize_with = "de_lenient_buffer"
    )]
    pub write_buffer: Option<KcpBufferSize>,
    #[serde(
        rename = "cwndMultiplier",
        default,
        deserialize_with = "de_lenient_u32"
    )]
    pub cwnd_multiplier: Option<u32>,
    #[serde(
        rename = "maxSendingWindow",
        default,
        deserialize_with = "de_lenient_u32"
    )]
    pub max_sending_window: Option<u32>,
    #[serde(default, deserialize_with = "de_lenient_bool")]
    pub congestion: Option<bool>,
    /// 官方对 `header` 不做形态校验（任意值都 Configuration OK，批次 245）。
    #[allow(dead_code)]
    #[serde(default, deserialize_with = "de_lenient_any")]
    pub header: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "de_lenient_string")]
    #[allow(dead_code)]
    pub seed: Option<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RangeConfig {
    pub from: i32,
    pub to: i32,
}

/// 官方 `Int32Range` 的错误文案（`infra/conf: ` 前缀来自 serial 层包装）。
pub const INVALID_INT_RANGE: &str =
    "infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer.";

/// 官方 `ParseRangeString` + `splitFromSecondDash`：`"114"`、`""`、`"-114-514"`、`"-1919--810"`、
/// `"1-2"` 都合法，其余（含 `"1-2-3"`）非法。
pub fn parse_range_string(s: &str) -> Option<(i64, i64)> {
    if let Ok(v) = s.parse::<i64>() {
        return Some((v, v));
    }
    if s.is_empty() {
        return Some((0, 0));
    }
    let pair: Vec<&str> = if let Some(rest) = s.strip_prefix('-') {
        // 从**第二个** `-` 处切分：`-114-514` → `-114` / `514`
        match rest.find('-') {
            Some(idx) => {
                let cut = idx + 1;
                vec![&s[..cut], &s[cut + 1..]]
            }
            None => vec![s],
        }
    } else {
        s.splitn(2, '-').collect()
    };
    if pair.len() == 2 {
        if let (Ok(a), Ok(b)) = (pair[0].parse::<i64>(), pair[1].parse::<i64>()) {
            return Some((a, b));
        }
    }
    None
}

fn range_from_json(v: &serde_json::Value) -> Option<(i64, i64)> {
    match v {
        serde_json::Value::String(s) => parse_range_string(s),
        // 官方 `Int32Range.UnmarshalJSON` 先试 `string`、再试 `int32`：数字超出 i32 就
        // 落到 `Invalid integer range`（字符串形态则由 `ParseRangeString` 解析后截断）。
        serde_json::Value::Number(n) => n
            .as_i64()
            .filter(|x| (i32::MIN as i64..=i32::MAX as i64).contains(x))
            .map(|x| (x, x)),
        _ => None,
    }
}

impl<'de> serde::Deserialize<'de> for RangeConfig {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        match range_from_json(&v) {
            Some((a, b)) => Ok(RangeConfig {
                from: a as i32,
                to: b as i32,
            }),
            None => Err(serde::de::Error::custom(INVALID_INT_RANGE)),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct XhttpSettings {
    #[serde(default)]
    #[serde(deserialize_with = "de_lenient_str_map")]
    pub headers: Option<std::collections::HashMap<String, String>>,
    #[serde(
        default,
        rename = "noGRPCHeader",
        alias = "no_grpc_header",
        deserialize_with = "de_lenient_bool_false"
    )]
    pub no_grpc_header: bool,
    #[serde(
        default,
        rename = "noSSEHeader",
        alias = "no_sse_header",
        deserialize_with = "de_lenient_bool_false"
    )]
    pub no_sse_header: bool,
    #[serde(default, rename = "scMaxEachPostBytes")]
    pub sc_max_each_post_bytes: Option<RangeConfig>,
    #[serde(default, rename = "scMinPostsIntervalMs")]
    pub sc_min_posts_interval_ms: Option<RangeConfig>,
    #[serde(default, rename = "scMaxBufferedPosts")]
    pub sc_max_buffered_posts: i64,
    #[serde(default, rename = "scStreamUpServerSecs")]
    pub sc_stream_up_server_secs: Option<RangeConfig>,
    /// 官方 `int32`；`null` 解成 0（批次 332）
    #[serde(
        default,
        rename = "serverMaxHeaderBytes",
        deserialize_with = "de_lenient_i32_zero"
    )]
    pub server_max_header_bytes: i32,
    pub path: Option<String>,
    pub host: Option<String>,
    pub mode: Option<String>,
    #[serde(
        default,
        rename = "httpVersion",
        deserialize_with = "de_lenient_string"
    )]
    pub http_version: Option<String>,
    /// 官方 26.11.9 只有 `sessionIDPlacement`；旧名 `sessionPlacement` 是未定义键（静默忽略）。
    #[serde(default, rename = "sessionIDPlacement")]
    pub session_placement: Option<String>,
    /// 官方 26.11.9 只有 `sessionIDKey`；旧名 `sessionKey` 是未定义键（静默忽略）。
    #[serde(default, rename = "sessionIDKey")]
    pub session_key: Option<String>,
    #[serde(rename = "seqPlacement")]
    pub seq_placement: Option<String>,
    #[serde(rename = "seqKey")]
    pub seq_key: Option<String>,
    #[serde(rename = "uplinkDataPlacement")]
    pub uplink_data_placement: Option<String>,
    #[serde(rename = "uplinkDataKey")]
    pub uplink_data_key: Option<String>,
    #[serde(rename = "uplinkHTTPMethod")]
    pub uplink_http_method: Option<String>,
    #[serde(rename = "uplinkChunkSize")]
    pub uplink_chunk_size: Option<RangeConfig>,
    #[serde(rename = "xPaddingBytes")]
    pub x_padding_bytes: Option<RangeConfig>,
    #[serde(rename = "xPaddingPlacement")]
    pub x_padding_placement: Option<String>,
    #[serde(rename = "xPaddingKey")]
    pub x_padding_key: Option<String>,
    #[serde(rename = "xPaddingHeader")]
    pub x_padding_header: Option<String>,
    #[serde(rename = "xPaddingMethod")]
    pub x_padding_method: Option<String>,
    #[serde(rename = "xPaddingObfsMode")]
    pub x_padding_obfs_mode: Option<bool>,
    #[serde(default, rename = "xmux", alias = "XmuxConfig")]
    pub xmux: Option<XmuxSettings>,
    /// 官方 `h2Params`（proto field 30）：h2 载体的 `http.HTTP2Config` 原始 JSON，
    /// 服务端 h2 启动时 best-effort 应用到 h2 crate Builder（hub.go:559-565）。
    /// 畸形 JSON 语法在配置解析期即报错；非对象在 checks 层按官方 `failed to parse HTTP2Config` 拒绝。
    #[serde(default, rename = "h2Params")]
    pub h2_params: Option<serde_json::Value>,
    /// 官方 `extra` 会二次反序列化成 `conf.SplitHTTPConfig`；rxray 只保留原值。
    #[serde(default)]
    pub extra: Option<serde_json::Value>,
    /// 官方 `SplitHTTPConfig.downloadSettings`：下载方向的独立 `StreamSettings`。
    /// `stream-one` 模式下用它会直接报错（批次 270 实测）。
    #[serde(default, rename = "downloadSettings")]
    pub download_settings: Option<Box<StreamSettings>>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct XmuxSettings {
    /// 官方五个字段都是 `Int32Range`（`"100-200"` / 整数 / `""` / 负数）
    #[serde(default, rename = "maxConcurrency")]
    pub max_concurrency: Option<XmuxIntRange>,
    #[serde(default, rename = "maxConnections")]
    pub max_connections: Option<XmuxIntRange>,
    #[serde(default, rename = "cMaxReuseTimes", alias = "maxConnectionReuseTimes")]
    pub c_max_reuse_times: Option<XmuxIntRange>,
    #[serde(default, rename = "hMaxRequestTimes", alias = "maxRequestTimes")]
    pub h_max_request_times: Option<XmuxIntRange>,
    #[serde(default, rename = "hMaxReusableSecs", alias = "maxReusableSecs")]
    pub h_max_reusable_secs: Option<XmuxIntRange>,
    #[serde(default, rename = "hKeepAlivePeriod")]
    pub h_keep_alive_period: Option<i64>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct WsSettings {
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub host: Option<String>,
    #[serde(default, deserialize_with = "de_lenient_map")]
    pub headers: std::collections::HashMap<String, String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct RealitySettings {
    #[serde(rename = "serverName")]
    pub server_name: Option<String>,
    #[serde(rename = "publicKey")]
    pub public_key: Option<String>,
    #[serde(rename = "shortId")]
    pub short_id: Option<String>,
    /// 客户端分支：官方把 `password` 当作 `publicKey` 的别名。
    #[serde(default)]
    pub password: Option<String>,
    /// 客户端分支：不设时官方补 `"/"`，非 `/` 开头报 `invalid "spiderX"`。
    #[serde(default, rename = "spiderX")]
    pub spider_x: Option<String>,
    #[serde(default, rename = "mldsa65Verify")]
    pub mldsa65_verify: Option<String>,
    #[allow(dead_code)]
    pub fingerprint: Option<String>,
    // --- 服务端侧 ---
    /// 官方 `dest` 是 `json.RawMessage`：数字 / 字符串 / `null` 都参与 target 推导，
    /// 其余形态得到空串再报 `please fill in a valid value for "target"`（批次 328）。
    #[serde(default, deserialize_with = "de_present_value")]
    pub dest: Option<serde_json::Value>,
    /// 官方 `Target` 与 `Dest` 互为 alias：`if c.Target != nil { c.Dest = c.Target }`。
    #[serde(default, deserialize_with = "de_present_value")]
    pub target: Option<serde_json::Value>,
    #[serde(rename = "serverNames", default, deserialize_with = "de_string_list")]
    pub server_names: Vec<String>,
    #[serde(rename = "privateKey")]
    pub private_key: Option<String>,
    #[serde(rename = "shortIds", default, deserialize_with = "de_string_list")]
    pub short_ids: Vec<String>,
    #[serde(rename = "maxTimeDiff", default, deserialize_with = "de_lenient_u64")]
    pub max_time_diff: u64,
    /// `xver` 官方是 `byte`；这里保留原始 JSON 值，尺寸错误交给校验阶段报官方文案。
    #[serde(default)]
    pub xver: Option<serde_json::Value>,
    #[serde(default, rename = "minClientVer")]
    pub min_client_ver: Option<String>,
    #[serde(default, rename = "maxClientVer")]
    pub max_client_ver: Option<String>,
    #[serde(default, rename = "mldsa65Seed")]
    pub mldsa65_seed: Option<String>,
    #[serde(default, rename = "limitFallbackUpload")]
    pub limit_fallback_upload: Option<serde_json::Value>,
    #[serde(default, rename = "limitFallbackDownload")]
    pub limit_fallback_download: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TlsSettings {
    #[serde(rename = "serverName")]
    pub server_name: Option<String>,
    #[serde(rename = "allowInsecure")]
    #[allow(dead_code)]
    pub allow_insecure: Option<bool>,
    #[serde(default, deserialize_with = "de_string_list")]
    pub alpn: Vec<String>,
    /// 官方 `curvePreferences`：TLS 客户端支持的密钥交换组名（canonical 如
    /// `curvep256`/`x25519`/`x25519mlkem768`；词表外的名字官方只告警后跳过）。
    /// 握手层在 `TlsClientPolicy::curve_groups` 里解析成组 ID；空表示用默认组合。
    #[serde(
        default,
        rename = "curvePreferences",
        deserialize_with = "de_string_list"
    )]
    pub curve_preferences: Vec<String>,
    #[serde(
        rename = "pinnedPeerCertSha256",
        default,
        deserialize_with = "de_lenient_string"
    )]
    pub pinned_peer_cert_sha256: Option<String>,
    /// 官方 `verifyPeerCertByName`（vcn）：逗号分隔的证书名列表。
    #[serde(
        rename = "verifyPeerCertByName",
        default,
        deserialize_with = "de_lenient_string"
    )]
    pub verify_peer_cert_by_name: Option<String>,
    #[serde(default, deserialize_with = "de_null_vec_certificates")]
    pub certificates: Vec<TlsCertificate>,
    /// 官方 `fingerprint`（uTLS 指纹名，出站构建期校验合法性）。
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct GrpcSettings {
    #[serde(rename = "serviceName", default)]
    pub service_name: Option<String>,
    /// 官方 `GRPCConfig.Authority`：gRPC dial 的 `:authority`，空则用目标地址。
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub authority: Option<String>,
    #[serde(
        default,
        rename = "permit_without_stream",
        deserialize_with = "de_lenient_bool"
    )]
    pub permit_without_stream: Option<bool>,
    #[serde(default, rename = "user_agent", deserialize_with = "de_lenient_string")]
    pub user_agent: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TlsCertificate {
    /// 官方 `[]string`：证书/公钥的 base64 字节（与 `certificateFile` 二选一）。
    #[serde(default, deserialize_with = "de_lenient_string_list_opt")]
    pub certificate: Option<Vec<String>>,
    #[serde(rename = "certificateFile")]
    pub certificate_file: Option<String>,
    #[serde(rename = "keyFile")]
    pub key_file: Option<String>,
    /// 官方 `Certificate.usage`：`ENCIPHERMENT`（默认）/`AUTHORITY_VERIFY`/`AUTHORITY_ISSUE`。
    #[serde(default)]
    pub usage: Option<String>,
    /// 官方 `Certificate.buildChain`：AUTHORITY_ISSUE 签出的叶证书是否带上 CA。
    #[serde(rename = "buildChain", default)]
    pub build_chain: bool,
}

/// 观测器 duration 错在 `serial.LoadConfig` 阶段的完整错误链。
pub(crate) fn observatory_decode_chain(err: String, path: &str) -> String {
    let format = {
        let f = crate::pbjson::format_of(path);
        if f.is_empty() {
            "json"
        } else {
            f
        }
    };
    // duration 类型错由 Go 内层 `json.Unmarshal` 产生，带 `at line 1 char <len>` 位置串，
    // 官方把它直接拼在 `failed to read config file` 后面（空格相连）。
    let sep = if err.starts_with("at line ") {
        " "
    } else {
        " > "
    };
    format!(
        "infra/conf/serial: failed to decode config: &{{Name:{path} Format:{format}}} > \
infra/conf/serial: failed to read config file{sep}{err}"
    )
}

/// 官方 `duration.Duration.UnmarshalJSON`：字符串走 `time.ParseDuration`，其余类型报
/// `invalid duration: <%v>`。只覆盖 observatory / burstObservatory 里的 interval 类字段。
fn duration_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    for (k, v) in obj {
        if !keys.contains(&k.as_str()) {
            continue;
        }
        match v.as_str() {
            Some(s) => {
                if let Err(e) = crate::godur::parse_duration(s) {
                    return Some(e);
                }
            }
            None => {
                // 官方 `duration.Duration.UnmarshalJSON` 先把非字符串值解到 float64，
                // 超出 f64 范围的数字在解码期就报类型错，比 `invalid duration` 更早。
                if v.is_number() && v.as_f64().is_none() {
                    let text = v.to_string();
                    return Some(format!(
                        "at line 1 char {} > json: cannot unmarshal number {text} into Go value of type float64",
                        text.len()
                    ));
                }
                return Some(format!(
                    "invalid duration: {}",
                    crate::godur::format_value(v)
                ));
            }
        }
    }
    None
}

/// `duration.Duration` 值错误（`invalid duration: …` 或 `time.ParseDuration` 文案）。
fn duration_node_error(raw: &str, n: &crate::jsonspan::Node) -> Option<String> {
    let piece = raw.get(n.start..n.end)?;
    let v: serde_json::Value = serde_json::from_str(piece).ok()?;
    match v.as_str() {
        Some(s) => crate::godur::parse_duration(s).err(),
        None => {
            // 见 `duration_field`：超范围数字按官方 `float64` 类型错回显原始文本。
            if v.is_number() && v.as_f64().is_none() {
                // char 是 Go 内层 unmarshal 的 offset，等于数字原文的字节长度。
                return Some(format!(
                    "at line 1 char {} > json: cannot unmarshal number {piece} into Go value of type float64",
                    piece.len()
                ));
            }
            Some(format!(
                "invalid duration: {}",
                crate::godur::format_value(&v)
            ))
        }
    }
}

/// observatory / burstObservatory 里 duration 字段错误的**偏移**与文案。
/// 官方按 JSON 键序解码，duration 错与同层其它字段的类型错谁先出现就报谁，
/// 因此调用方需要用偏移与 `decode_span_error_pos` 比较。
pub(crate) fn observatory_duration_span(text: &str) -> Option<(usize, String)> {
    use crate::jsonspan::{Kind, Node};
    let root: Node = crate::jsonspan::parse(text)?;
    let Kind::Object(top) = &root.kind else {
        return None;
    };
    for f in top {
        if f.key.eq_ignore_ascii_case("observatory") {
            let Kind::Object(obj) = &f.value.kind else {
                continue;
            };
            for g in obj {
                if !g.key.eq_ignore_ascii_case("probeInterval") {
                    continue;
                }
                if let Some(e) = duration_node_error(text, &g.value) {
                    return Some((g.value.start, e));
                }
            }
        } else if f.key.eq_ignore_ascii_case("burstObservatory") {
            let Kind::Object(obj) = &f.value.kind else {
                continue;
            };
            for g in obj {
                if !g.key.eq_ignore_ascii_case("pingConfig") {
                    continue;
                }
                let Kind::Object(pc) = &g.value.kind else {
                    continue;
                };
                for h in pc {
                    if !(h.key.eq_ignore_ascii_case("interval")
                        || h.key.eq_ignore_ascii_case("timeout"))
                    {
                        continue;
                    }
                    if let Some(e) = duration_node_error(text, &h.value) {
                        return Some((h.value.start, e));
                    }
                }
            }
        }
    }
    None
}

/// 解码期检查：按文档顺序遍历顶层键，碰到 observatory / burstObservatory 就按
/// Go 的字段解码顺序（文档顺序）检查 duration 字段。返回第一条错误文案。
/// 观察器的 `duration.Duration` 解码期错误（`-dump` 也触发，批次 318）。
pub(crate) fn observatory_decode_error(root: &serde_json::Value) -> Option<String> {
    observatory_scan(root)
}

fn observatory_scan(root: &serde_json::Value) -> Option<String> {
    let obj = root.as_object()?;
    for (k, v) in obj {
        match k.as_str() {
            "observatory" => {
                if let Some(o) = v.as_object() {
                    // 官方 observatory 段只有 probeInterval 是 duration，其余键未知被忽略。
                    if let Some(e) = duration_field(o, &["probeInterval"]) {
                        return Some(e);
                    }
                }
            }
            "burstObservatory" => {
                if let Some(o) = v.as_object() {
                    if let Some(pc) = o.get("pingConfig").and_then(|x| x.as_object()) {
                        if let Some(e) = duration_field(pc, &["interval", "timeout"]) {
                            return Some(e);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// 解码期（官方 `serial.DecodeJSONConfig`）的 Go 类型错误：返回完整错误链。
/// 官方 `-dump` 也走同一条解码路径（`core.GetMergedConfig`），因此 dump 复用本函数（批次 318）。
pub(crate) fn decode_span_error(text: &str, path: &str) -> Option<String> {
    decode_span_error_pos(text, path).map(|(_, msg)| msg)
}

/// 同 [`decode_span_error`]，但额外返回错误值在全文中的偏移，供调用方与
/// observatory duration 错按「官方按 JSON 键序解码」的先后规则比较。
pub(crate) fn decode_span_error_pos(text: &str, path: &str) -> Option<(usize, String)> {
    // `routing.balancers[].strategy` / `.strategy.type` 的 Go 类型错误发生在
    // `serial.DecodeJSONConfig` 的解码期，必须带 `at line L char C`（批次 236）。
    // `inbounds[].port` 的 `PortList` 解码期错误；`null` 那条属于 Build 期，单独走。
    let port_err = crate::jsonspan::inbound_port_error(text)
        .filter(|(_, _, m)| !m.starts_with("infra/conf: failed to build inbound config"));
    let mut span_err: Option<(usize, Option<u32>, bool, String)> =
        port_err.map(|(p, c, m)| (p, c, false, m));
    if let Some((pos, ch, msg)) = crate::jsonspan::inbound_listen_error(text) {
        if span_err.as_ref().is_none_or(|s| pos < s.0) {
            span_err = Some((pos, Some(ch), false, msg));
        }
    }
    if let Some((pos, msg)) = crate::jsonspan::dns_server_error(text) {
        if span_err.as_ref().is_none_or(|s| pos < s.0) {
            span_err = Some((pos, None, false, msg));
        }
    }
    for (pos, char_override, use_doc, msg) in crate::jsonspan::dns_routing_decode_error(text) {
        if span_err.as_ref().is_none_or(|s| pos < s.0) {
            span_err = Some((pos, char_override, use_doc, msg));
        }
    }
    for (pos, msg) in crate::jsonspan::misc_decode_error(text) {
        if span_err.as_ref().is_none_or(|s| pos < s.0) {
            span_err = Some((pos, None, true, msg));
        }
    }
    for (pos, use_doc, msg) in crate::jsonspan::sections_decode_error(text) {
        if span_err.as_ref().is_none_or(|s| pos < s.0) {
            span_err = Some((pos, None, use_doc, msg));
        }
    }
    for (pos, msg) in [
        crate::jsonspan::balancer_strategy_decode_error(text),
        crate::jsonspan::policy_decode_error(text),
        crate::jsonspan::schema_decode_error(text),
        crate::jsonspan::stream_settings_error(text),
    ]
    .into_iter()
    .flatten()
    {
        if span_err.as_ref().is_none_or(|s| pos < s.0) {
            // `alpn` 的 string-list 错误文案不带 `at line/char`（批次 245）。
            let use_doc = !(msg.starts_with("infra/conf: unknown format of a string list")
                || msg.starts_with("infra/conf: Invalid integer range"));
            span_err = Some((pos, None, use_doc, msg));
        }
    }
    // 构建期顺序：官方先 port/listen，再 BuildStreamSettings（含 finalmask），
    // 最后按协议解析 settings。若按位置选中的是 settings 类型错误，
    // 而同配置的流设置本身有错，官方会先报流设置。
    if let Some((_, _, _, msg)) = span_err.as_ref() {
        let settings_like = msg.contains("Go value of type conf.")
            || msg.contains("Go struct field conf.")
            || msg.contains("failed to load inbound detour config for protocol")
            || msg.contains("failed to load outbound detour config for protocol");
        if settings_like && !msg.contains("unknown config id") {
            if let Some((pos, smsg)) = crate::jsonspan::stream_settings_error(text) {
                let use_doc = !(smsg.starts_with("infra/conf: unknown format of a string list")
                    || smsg.starts_with("infra/conf: Invalid integer range"));
                span_err = Some((pos, None, use_doc, smsg));
            }
        }
    }
    if let Some((pos, char_override, use_doc, msg)) = span_err {
        let format = {
            let f = crate::pbjson::format_of(path);
            if f.is_empty() {
                "json"
            } else {
                f
            }
        };
        // 严格模式走官方 `json.Unmarshal`：前缀换 `failed to parse remote JSON config` 且不带位置。
        let strict =
            crate::configfmt::json_error_prefix().ends_with("failed to parse remote JSON config");
        let at = if strict {
            String::new()
        } else if use_doc {
            crate::jsonspan::line_char(text, pos)
                .map(|(l, c)| format!("at line {l} char {c} "))
                .unwrap_or_default()
        } else {
            // 官方 `findOffset(jsonContent.Bytes(), tErr.Offset)`：把**片段内**的
            // `UnmarshalTypeError.Offset` 当成整份文件里的字节下标算行列（这是官方的
            // 既有行为，片段偏移被误用在全文上），因此这里同样按全文偏移换算。
            char_override
                .and_then(|c| crate::jsonspan::line_char(text, c as usize))
                .map(|(l, c)| format!("at line {l} char {c} "))
                .unwrap_or_default()
        };
        // 官方回显输入键名（`Config.routing.RULES`）；这里按原文把路径重拼一遍（批次 354）。
        let msg = crate::jsonspan::recase_path(text, &msg);
        let prefix = if strict {
            "failed to parse remote JSON config"
        } else {
            "failed to read config file"
        };
        return Some((
            pos,
            format!(
                "infra/conf/serial: failed to decode config: &{{Name:{path} Format:{format}}} > \
infra/conf/serial: {prefix} {at}> {msg}"
            ),
        ));
    }
    None
}

/// `convert pb` 的解码阶段：与官方 `serial.DecodeJSONConfig` 同一层，但外层是
/// convert 的 `failed to load config: …`（不带 `-test` 路径上的 `parse <path>: …`）。
///
/// 官方 convert 也先走 `mergeConfigs`（逐文件 `decode` 再 `Override`），所以这里
/// 复用同一套语法错 / 解码期类型错的判定，只换外包装。
pub(crate) fn convert_decode_value(text: &str, path: &str) -> Result<serde_json::Value, String> {
    let format = {
        let f = crate::conf::pbjson::format_of(path);
        if f.is_empty() {
            "json"
        } else {
            f
        }
    };
    // strict 模式（`xray.json.strict`）里这一层前缀是 `failed to parse remote JSON config`，
    // 宽松模式才是 `failed to read config file`（与 `-test` 共用 `json_error_prefix`）。
    let prefix = crate::configfmt::json_error_prefix();
    let chain = |detail: &str| -> String {
        let sep = if detail.starts_with("at line ") {
            " "
        } else {
            " > "
        };
        format!(
            "failed to load config: infra/conf/serial: failed to decode config: &{{Name:{path} Format:{format}}} > \
{prefix}{sep}{detail}"
        )
    };
    let strict_json = crate::configfmt::strict_json_enabled();
    if let Some((line, ch)) = json_depth_overflow(text, 10_000) {
        return Err(chain(&format!(
            "at line {line} char {ch} > exceeded max depth"
        )));
    }
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    let value = <crate::configfmt::GoNode as serde::Deserialize>::deserialize(
        serde_stacker::Deserializer::new(&mut de),
    )
    .map(|node| node.into_value_resolved())
    .map_err(|e| {
        let detail = go_json_syntax_error(text, &e).unwrap_or_else(|| e.to_string());
        let detail = if strict_json {
            strip_position(&detail)
        } else {
            detail
        };
        chain(&detail)
    })?;
    if strict_json {
        de.end().map_err(|e| {
            let detail = go_json_syntax_error(text, &e).unwrap_or_else(|| e.to_string());
            chain(&strip_position(&detail))
        })?;
    }
    // 顶层必须能解成 `conf.Config`（struct）：标量/数组报
    // `json: cannot unmarshal <type> into Go value of type conf.Config`。
    if let Some(err) = go_json_top_type_error(text, &value) {
        return Err(chain(&err));
    }
    if let Some((_pos, msg)) = decode_span_error_pos(text, path) {
        return Err(format!("failed to load config: {msg}"));
    }
    Ok(value)
}

/// 把 `serde_json` 的语法错误映射成 Go `encoding/json` 的措辞。
///
/// 官方文案分两段：`failed to read config file at line L char C > invalid character 'x' …`
/// （`char` 是行内字节偏移 + 1）。Go 的 scanner 在「期望键/值但撞到容器闭符」时用不带
/// offset 的错误，此时**不打印** `at line`：对象键位置的 `}`/`]`、值位置的 `}`、
/// 数组值位置的 `]`（`{"a":1,}`、`[1,]`、`{"inbounds": [}`）。输入被截断时报
/// `failed to read config file > unexpected EOF`。无法等价映射时返回 `None`，
/// 调用方退回 serde 原文。
pub fn go_json_syntax_error(text: &str, e: &serde_json::Error) -> Option<String> {
    let msg = e.to_string();
    let body = msg.split(" at line ").next().unwrap_or(&msg);
    if body.starts_with("EOF while parsing") {
        return Some("unexpected EOF".to_string());
    }
    let line_text = text
        .split('\n')
        .nth(e.line().saturating_sub(1))
        .unwrap_or("");
    let idx = e.column().saturating_sub(1);
    let (mut byte_off, mut ch) = line_text
        .char_indices()
        .nth(idx)
        .map(|(b, c)| (b, Some(c)))
        .unwrap_or((line_text.len(), None));
    // serde 的 `trailing comma` 有时把列指到该行**行尾之后**（闭符后面还有换行时），
    // 而 Go 报的是闭符本身的位置，回退到行内最后一个字符。
    if ch.is_none() && body.starts_with("trailing comma") {
        if let Some((b, c)) = line_text.char_indices().last() {
            byte_off = b;
            ch = Some(c);
        }
    }
    // Go 的 scanner 在 `0` 后紧跟数字时把 `0` 当成完整数字收尾，随后按「值已结束」的
    // 状态报错；serde 统一报 `invalid number`，直接落进下面 `in numeric literal` 就会
    // 与官方不同（真值与判定见 `leading_zero_state_kind`）。
    let early_kind = if body.starts_with("invalid number") {
        leading_zero_state_kind(text, line_start(text, e.line()) + byte_off)
    } else {
        None
    };
    let abs0 = line_start(text, e.line()) + byte_off;
    // 字符串里的原始控制字符：Go 报 `invalid character '\t' in string`（`%q` 风格转义），
    // 且位置指向**控制字符本身**——serde 对原始换行会把位置报到下一行行首，
    // 这里往前找回收到的那个字节。
    if body.starts_with("control character") {
        let bytes = text.as_bytes();
        let mut pos = abs0;
        if !bytes.get(pos).is_some_and(|&c| c < 0x20) {
            for back in 1..=3usize {
                if pos >= back && bytes[pos - back] < 0x20 {
                    pos -= back;
                    break;
                }
            }
        }
        let lit = go_char_lit(bytes.get(pos).map(|&c| c as char));
        let base = format!("invalid character {lit} in string");
        if pos + 1 >= bytes.len() {
            return Some(base);
        }
        let (line, col) = go_line_char(text, pos);
        return Some(format!("at line {line} char {col} > {base}"));
    }
    // 非法转义：Go 报整段转义序列（`\q`、`\uZZZZ`），不是单个字符。
    if body.starts_with("invalid escape") {
        let esc = json_escape_sequence(text, abs0);
        let base = format!("invalid escape sequence `{esc}` in string");
        return Some(if abs0 + 1 >= text.len() {
            base
        } else {
            format!("at line {} char {} > {base}", e.line(), byte_off + 1)
        });
    }
    // 未完成的字面量（`nul`、`tru`、`fals`）：Go 报 `in literal <lit> (expecting '<c>')`。
    if body.starts_with("expected ident") {
        if let Some((lit, expect)) = json_literal_hint(text, abs0) {
            let at = text[abs0..].chars().next();
            let base = format!(
                "invalid character {} in literal {lit} (expecting '{expect}')",
                go_char_lit(at)
            );
            return Some(if abs0 + 1 >= text.len() {
                base
            } else {
                format!("at line {} char {} > {base}", e.line(), byte_off + 1)
            });
        }
    }
    // `trailing comma` 的字符是容器的闭符，措辞按所在容器定。
    let kind = if let Some(k) = early_kind {
        k
    } else if body.starts_with("trailing comma") {
        match innermost_container(text, line_start(text, e.line()) + byte_off) {
            Some('{') => "looking for beginning of object key string",
            Some('[') => "looking for beginning of value",
            _ => return None,
        }
    } else if body.starts_with("key must be a string") {
        "looking for beginning of object key string"
    } else if body.starts_with("expected `,` or `}`") {
        "after object key:value pair"
    } else if body.starts_with("expected `,` or `]`") {
        "after array element"
    } else if body.starts_with("expected `:`") {
        "after object key"
    } else if body.starts_with("trailing characters") {
        "after top-level value"
    } else if body.starts_with("invalid escape") {
        "in string escape code"
    } else if body.starts_with("control character") || body.contains("while parsing a string") {
        "in string"
    } else if body.starts_with("invalid number") {
        "in numeric literal"
    } else if body.starts_with("expected value")
        || body.starts_with("expected ident")
        || body.starts_with("expected `true`")
        || body.starts_with("expected `false`")
        || body.starts_with("expected `null`")
        || body.starts_with("expected `\"`")
    {
        "looking for beginning of value"
    } else {
        return None;
    };
    // 官方 `findOffset` 只在 `offset >= len(b)` 或 `offset < 0` 时返回 `nil`（不打印位置）；
    // `SyntaxError.Offset` 是**错误字符的 1 起字节偏移**。所以「闭符恰是文件最后一个字节」
    // 时不打印位置（`{"a":1,}`、`[1,]`、`{"inbounds": [}`），而闭符后面还有内容时照常打印
    // （`{"outbounds":[{},]}` 报 `at line 1 char 38`）。位置与容器类型无关。
    let mut abs = line_start(text, e.line()) + byte_off;
    let mut final_ch = ch;
    if body.starts_with("trailing comma") {
        // serde 的列可能指到闭符之后（闭符后还有换行/空白时），Go 报的始终是闭符本身：
        // 从候选位置向前找对应的闭符，再反算行列。
        let close = if kind == "looking for beginning of object key string" {
            '}'
        } else {
            ']'
        };
        let upto = abs.min(text.len());
        // serde 的列在「逗号后紧跟闭符」时可能停在逗号上，闭符要在其后；先向后找，找不到再向前。
        let found = text
            .get(upto..)
            .and_then(|tail| {
                tail.char_indices()
                    .find(|&(_, c)| c == close)
                    .map(|(i, c)| (upto + i, c))
            })
            .or_else(|| text[..upto].char_indices().rev().find(|&(_, c)| c == close));
        if let Some((i, c)) = found {
            abs = i;
            final_ch = Some(c);
        }
    }
    let no_pos = abs + 1 >= text.len();
    if no_pos {
        return Some(format!(
            "invalid character {} {kind}",
            go_char_lit(final_ch)
        ));
    }
    let (line_no, char_no) = if body.starts_with("trailing comma") {
        let l = 1 + text[..abs].matches('\n').count();
        (l, abs - line_start(text, l) + 1)
    } else {
        (e.line(), byte_off + 1)
    };
    Some(format!(
        "at line {line_no} char {char_no} > invalid character {} {kind}",
        go_char_lit(final_ch)
    ))
}

/// 顶层不是对象时的 Go 文案（`conf.Config` 是 struct）：
/// `json: cannot unmarshal <type> into Go value of type conf.Config`。
/// 实测只有数组带 `at line L char C`，且位置固定按输入偏移 1 换算（首个字节是换行时
/// 报 `line 2 char 0`）。`null` 解成零值 Config，不报错。
pub fn go_json_top_type_error(text: &str, value: &serde_json::Value) -> Option<String> {
    let (go, with_pos) = match value {
        serde_json::Value::Object(_) | serde_json::Value::Null => return None,
        serde_json::Value::String(_) => ("string", false),
        serde_json::Value::Number(_) => ("number", false),
        serde_json::Value::Bool(_) => ("bool", false),
        serde_json::Value::Array(_) => ("array", true),
    };
    let base = format!("json: cannot unmarshal {go} into Go value of type conf.Config");
    if !with_pos {
        return Some(base);
    }
    let (line, ch) = go_offset_pos(text, 1);
    Some(format!("at line {line} char {ch} > {base}"))
}

/// Go 侧 `GetLineNumber(offset)`：`offset` 是从 1 起的字节偏移，
/// 返回 1 起的行号与 0 起的行内字节位置。
fn go_offset_pos(text: &str, offset: usize) -> (usize, usize) {
    let b = text.as_bytes();
    let mut line = 1;
    let mut ch = 0;
    for &x in b.iter().take(offset.min(b.len())) {
        if x == b'\n' {
            line += 1;
            ch = 0;
        } else {
            ch += 1;
        }
    }
    (line, ch)
}

/// `text` 里第 `line`（1 起）行之前的字节数。
fn line_start(text: &str, line: usize) -> usize {
    text.split('\n')
        .take(line.saturating_sub(1))
        .map(|l| l.len() + 1)
        .sum()
}

/// `pos` 之前（不含）未闭合的最内层容器：`{` 或 `[`。跳过字符串内容与转义。
fn innermost_container(text: &str, pos: usize) -> Option<char> {
    let b = text.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut in_str = false;
    let mut esc = false;
    for &c in b.iter().take(pos.min(b.len())) {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'[' | b'{' => stack.push(c),
            b']' | b'}' => {
                stack.pop();
            }
            _ => {}
        }
    }
    stack.last().map(|&c| c as char)
}

/// Go scanner 对「`0` 后面紧跟数字」的特殊收尾：它把 `0`（或 `-0`）当成一个完整数字
/// 结束掉，紧接着按「值已结束」的状态报错，因此措辞取决于所在容器——对象里是
/// `after object key:value pair`，数组里是 `after array element`，顶层是
/// `after top-level value`。serde 把这类输入统一报成 `invalid number`，必须在通用映射
/// 之前拦下，否则会落成 `in numeric literal`。
///
/// 官方 26.11.9 实测真值：
/// `{"a":01}` → char 7 `'1' after object key:value pair`；
/// `{"a":-01}` → char 8 `'1' after object key:value pair`；
/// `{"a":00}` → char 7 `'0' after object key:value pair`；
/// `{"a":[1,01]}` → char 10 `'1' after array element`。
/// `{"a":0.01}` 合法（`0` 后面的 `.` 能继续这个数字），所以只在错字是数字时命中。
fn leading_zero_state_kind(text: &str, pos: usize) -> Option<&'static str> {
    let b = text.as_bytes();
    if pos >= b.len() || !b[pos].is_ascii_digit() {
        return None;
    }
    // 错字前一个字节必须是 `0`，且这个 `0` 不能是更长数字（`10`）或小数（`0.0`）的一部分。
    if pos == 0 || b[pos - 1] != b'0' {
        return None;
    }
    let before = if pos >= 2 && b[pos - 2] == b'-' {
        pos - 2
    } else {
        pos - 1
    };
    if before > 0 {
        let c = b[before - 1];
        if c.is_ascii_digit() || c == b'.' {
            return None;
        }
    }
    Some(match innermost_container(text, pos) {
        Some('{') => "after object key:value pair",
        Some('[') => "after array element",
        _ => "after top-level value",
    })
}

/// Go `SyntaxError` 里字符的显示形式（`'b'` / `'\x00'` / `'\\'`）。
/// 去掉 Go 位置串前缀（strict 模式的 `json.Unmarshal` 错误不带 `at line/char`）。
fn strip_position(detail: &str) -> String {
    match detail.split_once(" > ") {
        Some((head, tail)) if head.starts_with("at line ") => tail.to_string(),
        _ => detail.to_string(),
    }
}

/// 值位置的非法转义序列：从保险位置的字符回溯到 `\`，按 `\x`/`\u`/`\U` 的位宽
/// 取满（Go 报的是整段 `\uZZZZ`，不是单个字符）。
fn json_escape_sequence(text: &str, abs: usize) -> String {
    let bytes = text.as_bytes();
    let mut i = abs.min(bytes.len());
    while i > 0 && bytes[i - 1] != b'\\' {
        i -= 1;
        if abs - i > 8 {
            return format!("\\{}", text[abs..].chars().next().unwrap_or('?'));
        }
    }
    if i == 0 {
        return format!("\\{}", text[abs..].chars().next().unwrap_or('?'));
    }
    let mut s = String::from("\\");
    let rest: Vec<char> = text[i..].chars().collect();
    if let Some(&c0) = rest.first() {
        s.push(c0);
        // 官方只对 `\u` 继续吞 4 个字节（不足也照吞），其余转义只报 `\` + 该字符。
        let width = if c0 == 'u' { 4 } else { 0 };
        for c in rest.iter().skip(1).take(width) {
            s.push(*c);
        }
    }
    s
}

/// 光标处正在构造的字面量：返回 (完整字面量, 期望的下一个字符)。
fn json_literal_hint(text: &str, abs: usize) -> Option<(&'static str, char)> {
    let bytes = text.as_bytes();
    let mut start = abs.min(bytes.len());
    let mut n = 0usize;
    while start > 0 && bytes[start - 1].is_ascii_lowercase() && n < 5 {
        start -= 1;
        n += 1;
    }
    let prefix = &text[start..abs.min(bytes.len())];
    ["null", "true", "false"].into_iter().find_map(|lit| {
        (!prefix.is_empty() && lit.starts_with(prefix) && prefix.len() < lit.len())
            .then(|| (lit, lit.as_bytes()[prefix.len()] as char))
    })
}

/// 官方 `findOffset(b, o)` 的行列口径：`o` 是错误字节的 1 起偏移，`char` 从 0 起算
/// （所以行内第 1 个字节报 `char 1`，撞到 `\n` 本身则报下一行的 `char 0`）。
fn go_line_char(text: &str, pos: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut ch = 0usize;
    for (i, &b) in text.as_bytes().iter().enumerate() {
        if i > pos {
            break;
        }
        if b == b'\n' {
            line += 1;
            ch = 0;
        } else {
            ch += 1;
        }
    }
    (line, ch)
}

fn go_char_lit(c: Option<char>) -> String {
    match c {
        Some('\'') => "'\\''".to_string(),
        Some('\\') => "'\\\\'".to_string(),
        // Go `%q` 的转义表：这几个控制字符有短形式，其余非打印字符才走 `\xNN`。
        Some('\u{7}') => "'\\a'".to_string(),
        Some('\u{8}') => "'\\b'".to_string(),
        Some('\t') => "'\\t'".to_string(),
        Some('\n') => "'\\n'".to_string(),
        Some('\u{b}') => "'\\v'".to_string(),
        Some('\u{c}') => "'\\f'".to_string(),
        Some('\r') => "'\\r'".to_string(),
        Some(c) if (c as u32) < 0x20 || c as u32 == 0x7f => format!("'\\x{:02x}'", c as u32),
        // Go 的 `%q` 把 U+FEFF 这类不可打印字符转义成 `\ufeff`。
        Some('\u{feff}') => "'\\ufeff'".to_string(),
        Some(c) => format!("'{c}'"),
        None => "'\\x00'".to_string(),
    }
}

/// `inbounds[].port = null` 归官方 Build 期（`failed to build inbound config`）。
fn inbound_port_build_only(text: &str) -> Option<String> {
    crate::jsonspan::inbound_port_error(text)
        .map(|(_, _, m)| m)
        .filter(|m| m.starts_with("infra/conf: failed to build inbound config"))
}

/// 按官方 `encoding/json` 的 `maxNestingDepth` 扫嵌套深度：`{`/`[` 计数、`}`/`]` 减少，
/// 超过 `limit` 立即返回 (行, 1-based 字节列)；字符串内的括号与转义不计。
pub(crate) fn json_depth_overflow(text: &str, limit: usize) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    let mut depth = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize;
    let mut i = 0usize;
    let mut in_str = false;
    while i < b.len() {
        let c = b[i];
        if in_str {
            match c {
                b'\\' => i += 2,
                b'"' => {
                    in_str = false;
                    i += 1;
                }
                b'\n' => {
                    line += 1;
                    line_start = i + 1;
                    i += 1;
                }
                _ => i += 1,
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > limit {
                    return Some((line, i - line_start + 1));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b'\n' => {
                line += 1;
                line_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod config_go_field_name_tests {
    use super::*;

    #[test]
    fn user_and_vnext_accept_any_field_case() {
        // 官方 `encoding/json` 先精确后忽略大小写匹配 tag，`ID`/`ADDRESS` 这些写法照样认。
        let u: User = serde_json::from_str(r#"{"ID":"a","EMAIL":"e","Security":"none"}"#).unwrap();
        assert_eq!(u.id, "a");
        assert_eq!(u.email.as_deref(), Some("e"));
        assert_eq!(u.security.as_deref(), Some("none"));
        let u: User = serde_json::from_str(r#"{"Id":"b","Flow":"xtls-rprx-vision"}"#).unwrap();
        assert_eq!(u.id, "b");
        assert_eq!(u.flow, "xtls-rprx-vision");

        let v: VNext =
            serde_json::from_str(r#"{"ADDRESS":"127.0.0.1","PORT":443,"Users":[{"ID":"c"}]}"#)
                .unwrap();
        assert_eq!(v.address.as_deref(), Some("127.0.0.1"));
        assert_eq!(v.port, 443);
        assert_eq!(v.users[0].id, "c");
    }

    #[test]
    fn trojan_server_accepts_any_field_case() {
        let s: TrojanServer =
            serde_json::from_str(r#"{"Address":"t.example","PORT":443,"PASSWORD":"pw"}"#).unwrap();
        assert_eq!(s.address.as_deref(), Some("t.example"));
        assert_eq!(s.port, Some(443));
        assert_eq!(s.password.as_deref(), Some("pw"));
    }
}

#[cfg(test)]
mod config_json_depth_tests {
    use super::*;

    #[test]
    fn json_depth_overflow_matches_go_max_nesting_depth() {
        let mk = |n: usize| format!("{{\"x\":{}", "[".repeat(n));
        // 9999 层不报（官方 maxNestingDepth=10000，含顶层 `{` 正好 10000）。
        assert_eq!(json_depth_overflow(&mk(9999), 10_000), None);
        // 第 10000 个 `[`（含顶层 `{` 共 10001 层）越界，`{"x":` 占 5 列 → 10005。
        assert_eq!(json_depth_overflow(&mk(10_000), 10_000), Some((1, 10_005)));
        assert_eq!(json_depth_overflow(&mk(10_001), 10_000), Some((1, 10_005)));
        // 字符串里的括号不计；跨行时回填行号与行内字节列（中文按字节算）。
        assert_eq!(
            json_depth_overflow("{\n\"a\": \"中文\", \"b\": [[[", 2),
            Some((2, 22))
        );
        assert_eq!(json_depth_overflow("{\"a\": \"[[[\"}", 2), None);
    }
}

#[cfg(test)]
mod final_mask_null_tests {
    use super::{Config, FinalMaskSettings};

    /// 官方 `FinalMask.TCP/UDP` 是 slice：`null` 解成 nil（不报错），元素 `null` 解成零值。
    #[test]
    fn null_mask_lists_are_accepted() {
        let m: FinalMaskSettings =
            serde_json::from_str(r#"{"tcp":null,"udp":[null,{"type":"noise"}]}"#)
                .expect("官方接受 null");
        assert!(m.tcp.is_empty());
        assert_eq!(m.udp.len(), 2);
        assert!(m.udp[0].kind.is_empty());
        assert_eq!(m.udp[1].kind, "noise");

        let m: FinalMaskSettings =
            serde_json::from_str(r#"{"tcp":[{"type":"sudoku"}]}"#).expect("正常数组照常解析");
        assert_eq!(m.tcp.len(), 1);
        assert!(m.udp.is_empty());
    }

    /// 官方 `encoding/json` 对 slice 字段拿到 `null` 是 no-op：`certificates` /
    /// `api.services` / `routing.balancers` / vless `fallbacks` / http `accounts` 全都要放行。
    #[test]
    fn null_collection_fields_are_accepted() {
        let c: Config = serde_json::from_str(
            r#"{"api":{"tag":"a","services":null},
                "routing":{"balancers":null,"rules":[]},
                "inbounds":[{"protocol":"vless","port":1,"settings":{"fallbacks":null}},
                            {"protocol":"http","port":2,"settings":{"accounts":null},
                             "streamSettings":{"security":"tls","tlsSettings":{"certificates":null}}}],
                "outbounds":[{"protocol":"freedom"}]}"#,
        )
        .expect("官方接受 null 集合");
        let api = c.api.as_ref().expect("api 段");
        assert!(api.services.is_empty());
        let routing = c.routing.as_ref().expect("routing 段");
        assert!(routing.balancers.is_empty());
        assert!(c.inbounds[0]
            .settings
            .as_ref()
            .unwrap()
            .fallbacks
            .is_empty());
        assert!(c.inbounds[1].settings.as_ref().unwrap().accounts.is_empty());
        let tls = c.inbounds[1]
            .stream_settings
            .as_ref()
            .and_then(|s| s.tls_settings.as_ref())
            .expect("tls 段");
        assert!(tls.certificates.is_empty());
    }
}

fn ci_value<'a>(o: &'a serde_json::Value, k: &str) -> Option<&'a serde_json::Value> {
    o.as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(k))
        .map(|(_, v)| v)
}

/// 官方 `FakeDNSPostProcessingStage` 的告警分支：`dns.servers` 里用了 `fakedns`，
/// 却没有任何 inbound 的 sniffing 里带 `fakedns` / `fakedns+others` 的 destOverride。
/// 官方这个 stage 是 `Config.Build` 的第一步，所以这条 Warning 排在其它构建期告警之前。
fn fakedns_dest_override_warning(value: &serde_json::Value) -> bool {
    let uses_fakedns = ci_value(value, "dns")
        .and_then(|d| ci_value(d, "servers"))
        .and_then(|s| s.as_array())
        .map(|servers| {
            servers.iter().any(|s| {
                let addr = match s {
                    serde_json::Value::String(t) => Some(t.as_str()),
                    other => ci_value(other, "address").and_then(|a| a.as_str()),
                };
                addr.is_some_and(|a| a.eq_ignore_ascii_case("fakedns"))
            })
        })
        .unwrap_or(false);
    if !uses_fakedns {
        return false;
    }
    let sniff_ok = ci_value(value, "inbounds")
        .and_then(|i| i.as_array())
        .map(|items| {
            items.iter().any(|ib| {
                let Some(sn) = ci_value(ib, "sniffing").filter(|v| v.is_object()) else {
                    return false;
                };
                if !ci_value(sn, "enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    return false;
                }
                ci_value(sn, "destOverride").is_some_and(|d| {
                    let hit = |t: &str| {
                        t.eq_ignore_ascii_case("fakedns")
                            || t.eq_ignore_ascii_case("fakedns+others")
                    };
                    match d {
                        serde_json::Value::String(t) => hit(t),
                        serde_json::Value::Array(a) => a.iter().filter_map(|x| x.as_str()).any(hit),
                        _ => false,
                    }
                })
            })
        })
        .unwrap_or(false);
    !sniff_ok
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        Self::load_text(text, path)
    }

    /// `load` 的文本入口：多配置合并后的文本走同一套解码期/Build 期检查（批次 312）。
    /// `path` 只用于错误文案里的 `Name:` 与格式推断。
    pub(crate) fn load_text(text: String, path: &str) -> Result<Self, String> {
        // 语法错优先于一切解码期/Build 期错误：官方 `encoding/json` 的扫描阶段遇到
        // 语法错直接 panic 返回，之前 `saveError` 存下的类型错会被丢掉
        // （`{"log": "a",\n}` 官方报 `line 2 char 1 invalid character '}' looking for
        // beginning of object key string`，而不是 log 的类型错）。
        // 流式 `Deserializer` 只解第一个 JSON 值，尾部垃圾不校验（`{"a":1} x` 判 OK）。
        let strict_json = crate::configfmt::strict_json_enabled();
        // 官方 `encoding/json` 的嵌套上限是 10000（第 10000 个开括号就报）；serde 默认
        // 128 层且措辞不同，先按官方规则扫一遍深度，再放开 serde 的限制。
        if let Some((line, ch)) = json_depth_overflow(&text, 10_000) {
            return Err(format!(
                "parse {path}: at line {line} char {ch} > exceeded max depth"
            ));
        }
        let mut de = serde_json::Deserializer::from_str(&text);
        de.disable_recursion_limit();
        // 走「保留重复键」的解码器再合并成 `Value`：官方 `json.NewDecoder().Decode(&Config)`
        // 遇到重复键是把后值**解码进已有字段**（struct 逐字段合并、slice 按下标合并+截断），
        // 不是整体覆盖；直接 `Value::deserialize` 会把前值丢掉。
        let mut value = <crate::configfmt::GoNode as serde::Deserialize>::deserialize(
            serde_stacker::Deserializer::new(&mut de),
        )
        .map(|node| node.into_value_resolved())
        .map_err(|e| {
            let detail = go_json_syntax_error(&text, &e).unwrap_or_else(|| e.to_string());
            let detail = if strict_json {
                strip_position(&detail)
            } else {
                detail
            };
            format!("parse {path}: {detail}")
        })?;
        // strict 走官方 `json.Unmarshal`：整个输入必须恰好是一个值，尾部多出的 token
        // （含注释的 `/`）报 `invalid character '/' after top-level value`，且不带位置串。
        if strict_json {
            de.end().map_err(|e| {
                let detail = go_json_syntax_error(&text, &e).unwrap_or_else(|| e.to_string());
                format!("parse {path}: {}", strip_position(&detail))
            })?;
        }
        // 解码期的 Go 类型错误（批次 236/245/279/318）；`-dump` 走同一个函数。
        // 官方按 JSON 键序解码：观测器 duration 字段若出现在出错的字段之前，
        // `invalid duration` 先报。
        let dur_span = observatory_duration_span(&text);
        if let Some((pos, msg)) = decode_span_error_pos(&text, path) {
            if let Some((dpos, dmsg)) = &dur_span {
                if *dpos < pos {
                    return Err(observatory_decode_chain(dmsg.clone(), path));
                }
            }
            // 官方先 Build 流设置（含 finalmask）再按协议解析 settings。本仓的 settings
            // 类型错在解码期就返回，会挡住 Build 期更早的错误；这里用同一份配置跑一遍
            // 构建探测，命中非 settings 类错误就改用构建期文案。
            if settings_like_msg(&msg) && !msg.contains("unknown config id") {
                if let Some(bmsg) = build_probe_error(&value) {
                    return Err(bmsg);
                }
            }
            return Err(msg);
        }
        // 无其它解码期错误时，observatory duration 仍可能先撞（span 版能回显原文）。
        if let Some((_dpos, dmsg)) = dur_span {
            return Err(observatory_decode_chain(dmsg, path));
        }
        // 官方在 `serial.LoadConfig` 反序列化阶段就会撞上 `duration.Duration` 的
        // `UnmarshalJSON`（observatory / burstObservatory 的 interval 类字段），
        // 报错链是 `failed to decode config: &{Name:x Format:json} > failed to read config file > …`。
        if let Some(err) = observatory_decode_error(&value) {
            return Err(observatory_decode_chain(err, path));
        }
        // `Config.Build` 最开始是 FakeDNS 后处理（唯一注册的 post-processing stage），
        // 它可能先打一条「定义了 FakeDNS 但没开 destOverride」的告警。
        if fakedns_dest_override_warning(&value) {
            crate::app::log::warn_pending(
                "infra/conf: Defined FakeDNS but haven't enabled FakeDNS destOverride at any inbound."
                    .to_string(),
            );
        }
        // 官方 `Config.Build` 的第一个配置段就是 `api`，`APIConfig.Build` 只校验
        // `tag` 非空；它要压过后面入站/出站的错误。
        if let Some(msg) = crate::jsonspan::api_build_error(&text) {
            return Err(msg);
        }
        // `inbounds[].port = null` 这类只在 Build 期报的错（`-dump` 不触发）。
        if let Some(msg) = inbound_port_build_only(&text) {
            return Err(msg);
        }
        // 官方 `routing.rules` 的元素是 `[]jsontext.Value`，元素字段错误发生在 Build 期，
        // 错误链不带 `at line/char`（批次 240）。
        if let Some(msg) = crate::jsonspan::rules_build_error(&text) {
            return Err(msg);
        }
        // 官方 Build 顺序实测：routing → dns → inbounds。
        if let Some(msg) = crate::jsonspan::balancer_build_error(&text) {
            return Err(msg);
        }
        if let Some(msg) = crate::jsonspan::dns_build_error(&text) {
            return Err(msg);
        }
        // 官方 Build 顺序：… → geodata → inbounds → outbounds；geodata 的 cron / asset url
        // 错误要压过入站、出站错误，`.dat` 迁移提示也在这里打（`-dump` 不触发）。
        if let Some(msg) = crate::conf::geodata::build_error(&value) {
            return Err(msg);
        }
        // 官方 Build 顺序：routing → dns → inbounds → outbounds。
        if let Some(msg) = crate::jsonspan::inbound_build_error(&text) {
            return Err(msg);
        }
        if let Some(msg) = crate::jsonspan::outbound_settings_error(&text) {
            return Err(msg);
        }
        // 顶层必须是对象或 `null`（官方解成零值 Config）；其余类型是
        // `json: cannot unmarshal <type> into Go value of type conf.Config`，
        // 其中数组带 `at line L char C`（位置固定按 offset=1 算），标量不带。
        if let Some(err) = go_json_top_type_error(&text, &value) {
            return Err(format!("parse {path}: {err}"));
        }
        // 顶层 `null` 官方解成零值 Config（`Configuration OK.`）。
        if value.is_null() {
            value = serde_json::Value::Object(serde_json::Map::new());
        }
        // 官方 `encoding/json` 的键名大小写不敏感（批次 354）：把结构体位置的键规范成
        // 官方标签后再进 serde，`PROTOCOL`/`RULES`/`PORT` 这类写法才有和官方一致的结果。
        crate::jsonspan::normalize_struct_keys(&mut value);
        // `xhttpSettings` 与 `splithttpSettings` 是同一个字段的两个入口，同时写不该报重复键。
        crate::jsonspan::dedupe_xhttp_alias(&mut value);
        let counts: Vec<Option<usize>> = value
            .get("inbounds")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|ib| match ib.get("port") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(p) => Some(port_count_of(p)),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut cfg: Self =
            serde_json::from_value(value).map_err(|e| format!("parse {path}: {e}"))?;
        cfg.inbound_port_counts = counts;
        Ok(cfg)
    }

    pub fn socks_inbound(&self) -> Option<&Inbound> {
        self.inbounds.iter().find(|i| i.protocol == "socks")
    }

    pub fn vless_inbound(&self) -> Option<&Inbound> {
        self.inbounds.iter().find(|i| i.protocol == "vless")
    }

    pub fn trojan_inbound(&self) -> Option<&Inbound> {
        self.inbounds.iter().find(|i| i.protocol == "trojan")
    }

    pub fn vmess_inbound(&self) -> Option<&Inbound> {
        self.inbounds.iter().find(|i| i.protocol == "vmess")
    }

    /// `protocol: hysteria`（官方 `proxy/hysteria` 协议入站，区别于 vless+`network: hysteria`）。
    pub fn hysteria_inbound(&self) -> Option<&Inbound> {
        self.inbounds.iter().find(|i| i.protocol == "hysteria")
    }

    pub fn proxy_outbound(&self) -> Option<&Outbound> {
        self.outbounds.iter().find(|o| o.protocol == "vless")
    }
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let raw = hex::decode(hex).map_err(|_| "invalid uuid".to_string())?;
    if raw.len() != 16 {
        return Err("invalid uuid length".into());
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn parse_reality_privkey(s: &str) -> Result<[u8; 32], String> {
    let raw = parse_reality_pubkey(s)?;
    Ok(raw)
}

pub fn parse_reality_pubkey(s: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        let raw = hex::decode(t).map_err(|_| "invalid hex key".to_string())?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    use base64::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t.trim_end_matches('='))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(t))
        .map_err(|_| "invalid base64 key".to_string())?;
    if raw.len() != 32 {
        return Err("reality public key must be 32 bytes".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod batch354_tests {
    use super::*;

    /// 键名大小写不敏感（批次 354）：`PROTOCOL`/`RUles` 等写法与官方一致。
    #[test]
    fn uppercase_keys_are_accepted_and_paths_echo_input_case() {
        let ok = r#"{"inbounds":[{"PORT":1080,"PROTOCOL":"socks","SETTINGS":{}}],"outbounds":[{"PROTOCOL":"freedom"}]}"#;
        let cfg = Config::load_text(ok.to_string(), "x.json").unwrap();
        assert_eq!(cfg.inbounds[0].protocol, "socks");
        assert_eq!(cfg.outbounds[0].protocol, "freedom");

        let bad = r#"{"routing":{"RULES":1},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom"}]}"#;
        let err = Config::load_text(bad.to_string(), "x.json").unwrap_err();
        assert!(
            err.contains("Config.routing.RULES of type []jsontext.Value"),
            "{err}"
        );
    }
}

#[cfg(test)]
mod fallback_tests {
    use super::*;

    /// 官方 `VLessInboundFallback.Dest` 是 `json.RawMessage`：数字按端口处理。
    #[test]
    fn numeric_fallback_dest_becomes_localhost_port() {
        let fb: Fallback = serde_json::from_str(r#"{"dest": 39451, "xver": 2}"#).unwrap();
        assert_eq!(fb.dest, "localhost:39451");
        assert_eq!(fb.xver, 2);
        let fb: Fallback = serde_json::from_str(r#"{"dest": "127.0.0.1:39451"}"#).unwrap();
        assert_eq!(fb.dest, "127.0.0.1:39451");
        // 越界/非数字不在解码期拒绝：官方 `Dest` 是 `json.RawMessage`，
        // Build 期才统一报 `VLESS fallbacks: please fill in a valid value ...`。
        assert_eq!(
            serde_json::from_str::<Fallback>(r#"{"dest": 70000}"#)
                .unwrap()
                .dest,
            ""
        );
        assert_eq!(
            serde_json::from_str::<Fallback>(r#"{"dest": true}"#)
                .unwrap()
                .dest,
            ""
        );
    }
}

#[cfg(test)]
mod xmux_tests {
    use super::MasqueXmuxSettings;

    fn parse(s: &str) -> Result<MasqueXmuxSettings, serde_json::Error> {
        serde_json::from_str::<MasqueXmuxSettings>(s)
    }

    #[test]
    fn xmux_range_accepts_official_forms_only() {
        // 整数写法（官方 `Int32Range` 两边都取该值）
        let a = parse(r#"{"hMaxRequestTimes": 7}"#).unwrap();
        let v = a.h_max_request_times.as_ref().unwrap();
        assert_eq!(v.bounds(600, 900).unwrap(), (7, 7));

        // 字符串 "a-b" 写法，且倒序也被摆正
        let b = parse(r#"{"hMaxReusableSecs": "30-10"}"#).unwrap();
        let v = b.h_max_reusable_secs.as_ref().unwrap();
        assert_eq!(v.bounds(1800, 3000).unwrap(), (10, 30));

        // 官方不接受 {from,to} 对象，这里也必须拒绝
        assert!(parse(r#"{"hMaxRequestTimes": {"from": 1, "to": 1}}"#).is_err());
        // 非法字符串同样在配置期报错
        assert!(parse(r#"{"hMaxRequestTimes": "abc"}"#).is_err());
        // 单端点字符串（"5"）官方 `ParseRangeString` 接受，两边都取 5
        let c = parse(r#"{"hMaxRequestTimes": "5"}"#).unwrap();
        assert_eq!(
            c.h_max_request_times
                .as_ref()
                .unwrap()
                .bounds(0, 0)
                .unwrap(),
            (5, 5)
        );
        // 空串按 0 处理；负数与负区间（"-10--5"）也合法（批次 332）
        let d = parse(r#"{"hMaxRequestTimes": ""}"#).unwrap();
        assert_eq!(
            d.h_max_request_times
                .as_ref()
                .unwrap()
                .bounds(0, 0)
                .unwrap(),
            (0, 0)
        );
        let e = parse(r#"{"hMaxReusableSecs": "-10--5"}"#).unwrap();
        assert_eq!(
            e.h_max_reusable_secs
                .as_ref()
                .unwrap()
                .bounds(0, 0)
                .unwrap(),
            (-10, -5)
        );
        assert!(parse(r#"{"hMaxRequestTimes": "1-2-3"}"#).is_err());
    }

    #[test]
    fn sockopt_tcp_names_accept_official_and_lowercase() {
        // 官方 JSON 名 `tcpCongestion` / `tcpWindowClamp`
        let a: super::Sockopt = serde_json::from_str(
            r#"{"tcpCongestion":"bbr","tcpWindowClamp":65535,"tcpUserTimeout":60000,"tcpMaxSeg":1400}"#,
        )
        .unwrap();
        assert_eq!(a.tcp_congestion.as_deref(), Some("bbr"));
        assert_eq!(a.tcp_window_clamp, Some(65535));
        assert_eq!(a.tcp_user_timeout, Some(60000));
        assert_eq!(a.tcp_max_seg, Some(1400));

        // 小写写法官方同样认（Go json 大小写不敏感），rxray 用 alias 收下
        let b: super::Sockopt = serde_json::from_str(r#"{"tcpcongestion":"cubic"}"#).unwrap();
        assert_eq!(b.tcp_congestion.as_deref(), Some("cubic"));

        // customSockopt（`type` 是 Rust 关键字，靠 rename 收）
        let c: super::Sockopt = serde_json::from_str(
            r#"{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"42","value":"7","type":"int"}]}"#,
        )
        .unwrap();
        assert_eq!(c.custom_sockopt.len(), 1);
        assert_eq!(c.custom_sockopt[0].kind, "int");
        assert_eq!(c.custom_sockopt[0].level, "6");
        assert_eq!(c.custom_sockopt[0].opt, "42");
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    fn parse(raw: &str) -> Result<Config, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// 官方 `map[uint32]*conf.Policy`：`levels` 自身 `null`（nil map）与某层值 `null`
    /// （nil 指针）都合法，解码后等同于「没有策略」（批次 238）。
    #[test]
    fn null_levels_and_null_entry_decode() {
        let a = parse(r#"{"policy":{"levels":null}}"#).unwrap();
        assert!(a.policy.unwrap().levels.is_empty());

        let b = parse(r#"{"policy":{"levels":{"0":null,"2":{"statsUserUplink":true}}}}"#).unwrap();
        let levels = b.policy.unwrap().levels;
        assert_eq!(levels.len(), 2);
        assert!(!levels["0"].stats_user_uplink);
        assert!(levels["2"].stats_user_uplink);

        let c = parse(r#"{"policy":null}"#).unwrap();
        assert!(c.policy.is_none());
    }

    /// 非对象的 `levels` / 非对象的层级值在 serde 层仍然拒绝（`-test` 的官方文案
    /// 由 `jsonspan::policy_decode_error` 在解码前产出，见 src/jsonspan.rs）。
    #[test]
    fn non_object_levels_rejected_by_serde() {
        assert!(parse(r#"{"policy":{"levels":[]}}"#).is_err());
        assert!(parse(r#"{"policy":{"levels":{"0":5}}}"#).is_err());
    }

    /// 切片字段的 `null` 在官方是 nil slice（空列表），rxray 也必须放行（批次 239）。
    #[test]
    fn null_slices_decode_as_empty() {
        let a = parse(r#"{"inbounds":null,"outbounds":null}"#).unwrap();
        assert!(a.inbounds.is_empty() && a.outbounds.is_empty());

        let b = parse(r#"{"routing":{"rules":null},"dns":{"servers":null}}"#).unwrap();
        assert!(b.routing.unwrap().rules.is_empty());
        assert!(b.dns.unwrap().servers.is_empty());

        // 元素为 null 仍是合法零值（Go 里是 nil 指针/零值结构），不能当错误。
        let c = parse(r#"{"inbounds":[null],"outbounds":[null]}"#).unwrap();
        assert_eq!(c.inbounds.len(), 1);
        assert_eq!(c.outbounds.len(), 1);
    }

    #[test]
    fn batch423_log_level_survives_struct_key_normalization() {
        // `normalize_struct_keys` 把 LOG 段的键规范成官方 pbjson 标签 `logLevel`；
        // `LogSettings` 必须两种拼写都认，否则 `loglevel: debug` 会退化成默认（info）。
        let mut v: serde_json::Value =
            serde_json::from_str(r#"{"log":{"loglevel":"debug"}}"#).unwrap();
        crate::jsonspan::normalize_struct_keys(&mut v);
        assert_eq!(v["log"]["logLevel"], "debug");
        let log: super::LogSettings = serde_json::from_value(v["log"].clone()).unwrap();
        assert_eq!(log.log_level.as_deref(), Some("debug"));

        let log: super::LogSettings = serde_json::from_str(r#"{"loglevel":"warning"}"#).unwrap();
        assert_eq!(log.log_level.as_deref(), Some("warning"));
        let log: super::LogSettings = serde_json::from_str(r#"{"logLevel":"error"}"#).unwrap();
        assert_eq!(log.log_level.as_deref(), Some("error"));
    }

    #[test]
    fn parse_ip_prefix_normalizes_and_rejects() {
        assert_eq!(
            parse_ip_prefix("192.168.1.1/24"),
            Some("192.168.1.1/24".to_string())
        );
        assert_eq!(
            parse_ip_prefix("10.0.0.1/32"),
            Some("10.0.0.1/32".to_string())
        );
        assert_eq!(
            parse_ip_prefix("2001:db8::1/64"),
            Some("2001:db8::1/64".to_string())
        );
        // 超界 / 坏地址 / 缺前缀 / 坏前缀长度
        assert_eq!(parse_ip_prefix("10.0.0.1/33"), None);
        assert_eq!(parse_ip_prefix("2001:db8::1/129"), None);
        assert_eq!(parse_ip_prefix("not-an-ip/24"), None);
        assert_eq!(parse_ip_prefix("1.2.3.4"), None);
        assert_eq!(parse_ip_prefix("1.2.3.4/xx"), None);
    }

    #[test]
    fn parse_wfp_leak_keywords_ports_and_prefixes() {
        // 纯关键字
        assert_eq!(parse_wfp_leak("dns").unwrap().render(), "dns");
        // 裸 dns 关键字本身不直接命中 53 端口判定，需经 expand_wfp_block_leak 展开
        assert!(!parse_wfp_leak("dns").unwrap().blocks_dns());
        assert_eq!(parse_wfp_leak("all").unwrap().render(), "all");
        assert!(parse_wfp_leak("all").unwrap().covers("tcp", 12345));
        let tcp = parse_wfp_leak("tcp").unwrap();
        assert_eq!(tcp.render(), "tcp");
        assert!(tcp.covers("tcp", 80));
        assert!(!tcp.covers("udp", 80));
        assert_eq!(parse_wfp_leak("udp").unwrap().render(), "udp");
        assert_eq!(parse_wfp_leak("icmp").unwrap().render(), "icmp");

        // 裸端口等价 TCP+UDP
        let p53 = parse_wfp_leak("53").unwrap();
        assert_eq!(p53.render(), "53");
        assert!(p53.covers("udp", 53));
        assert!(p53.blocks_dns());
        assert_eq!(parse_wfp_leak("10-20").unwrap().render(), "10-20");

        // 协议带端口
        assert_eq!(parse_wfp_leak("tcp/80").unwrap().render(), "tcp/80");
        let tcp80 = parse_wfp_leak("tcp/80").unwrap();
        assert!(tcp80.covers("tcp", 80));
        assert!(!tcp80.covers("tcp", 81));
        assert_eq!(parse_wfp_leak("udp/53").unwrap().render(), "udp/53");

        // CIDR 前缀（v4 裸写、v6 必须括号）
        assert_eq!(
            parse_wfp_leak("192.168.1.0/24:tcp/80").unwrap().render(),
            "192.168.1.0/24:tcp/80"
        );
        assert_eq!(
            parse_wfp_leak("[2001:db8::/64]:udp/53").unwrap().render(),
            "[2001:db8::/64]:udp/53"
        );

        // tcp/1-65535 全端口归一为无端口协议名
        assert_eq!(parse_wfp_leak("tcp/1-65535").unwrap().render(), "tcp");

        // 非法输入
        assert!(parse_wfp_leak("dns/53").is_none()); // 关键字不允许带端口
        assert!(parse_wfp_leak("all/1-10").is_none());
        assert!(parse_wfp_leak("tcp/70000").is_none()); // 端口超 u16
        assert!(parse_wfp_leak("tcp/100-50").is_none()); // 区间倒置
        assert!(parse_wfp_leak("tcp/0").is_none()); // 零端口
        assert!(parse_wfp_leak("foo/80").is_none()); // 未知协议名带端口
        assert!(parse_wfp_leak("[192.168.1.0/24]:tcp/80").is_none()); // 括号却给 v4
        assert!(parse_wfp_leak("2001:db8::/64:tcp/80").is_none()); // v6 未加括号
    }

    /// Go 的 `json.Unmarshal` 把 `null` 解到 `string` 当零值空串，元素保留；
    /// tun 的 `autoSystemWfpBlockLeak` 因此会在展开时报
    /// `unknown autoSystemWfpBlockLeak value: `（空值），而不是被静默丢弃。
    #[test]
    fn string_list_null_element_becomes_empty_string() {
        #[derive(serde::Deserialize)]
        struct W {
            #[serde(default, deserialize_with = "de_lenient_string_list")]
            list: Vec<String>,
            #[serde(default, deserialize_with = "de_lenient_string_list_opt")]
            opt: Option<Vec<String>>,
        }

        let w: W = serde_json::from_str(r#"{"list":["dns",null,"[::/0]:icmp"]}"#).unwrap();
        assert_eq!(w.list, vec!["dns", "", "[::/0]:icmp"]);
        assert!(w.opt.is_none());

        // 显式 null 与缺省都保持 None。
        let w: W = serde_json::from_str(r#"{"opt":null}"#).unwrap();
        assert!(w.opt.is_none());

        // 元素级 null 保留成空串（证书 `certificate: [null]` 的官方语义）。
        let w: W = serde_json::from_str(r#"{"opt":[null]}"#).unwrap();
        assert_eq!(w.opt, Some(vec![String::new()]));

        // 单个字符串按 `,` 拆分（官方 `StringList` 的第二条分支）。
        let w: W = serde_json::from_str(r#"{"list":"a,b"}"#).unwrap();
        assert_eq!(w.list, vec!["a", "b"]);
    }

    #[test]
    fn expand_wfp_block_leak_expands_and_dedups() {
        // dns 展开为 53/853/windnsclient，且不保留原始 dns 项
        let out = expand_wfp_block_leak(&["dns".to_string()]).unwrap();
        assert_eq!(out, vec!["53", "853", "windnsclient"]);

        // allexceptlan 先保留自身再展开
        let out = expand_wfp_block_leak(&["allexceptlan".to_string()]).unwrap();
        assert_eq!(out, vec!["allexceptlan", "53", "853", "windnsclient"]);

        // 普通协议项原样保留
        let out = expand_wfp_block_leak(&["tcp/80".to_string()]).unwrap();
        assert_eq!(out, vec!["tcp/80"]);

        // 去重
        let out = expand_wfp_block_leak(&["53".to_string(), "53".to_string()]).unwrap();
        assert_eq!(out, vec!["53"]);

        // 非法值传播错误
        assert!(expand_wfp_block_leak(&["bogus/1-2".to_string()]).is_err());
    }

    #[test]
    fn blocks_system_dns_detects_dns_leaks() {
        // 未展开的裸 dns 不被直接识别；展开成 53/853/windnsclient 后才命中
        assert!(!blocks_system_dns(&["dns".to_string()]));
        let expanded_dns = expand_wfp_block_leak(&["dns".to_string()]).unwrap();
        assert!(blocks_system_dns(&expanded_dns));
        assert!(blocks_system_dns(&["windnsclient".to_string()]));
        assert!(blocks_system_dns(&["tcp/53".to_string()]));
        assert!(blocks_system_dns(&["udp/53".to_string()]));
        assert!(!blocks_system_dns(&["tcp/80".to_string()]));
        assert!(!blocks_system_dns(&["bogus".to_string()]));
    }

    #[test]
    fn parse_range_string_handles_negative_and_malformed() {
        assert_eq!(parse_range_string("42"), Some((42, 42)));
        assert_eq!(parse_range_string(""), Some((0, 0)));
        assert_eq!(parse_range_string("10-20"), Some((10, 20)));
        // 负数起始：从第二个 '-' 切分
        assert_eq!(parse_range_string("-114-514"), Some((-114, 514)));
        assert_eq!(parse_range_string("-1919--810"), Some((-1919, -810)));
        // 单个负整数走整数解析
        assert_eq!(parse_range_string("-5"), Some((-5, -5)));
        // 非法
        assert_eq!(parse_range_string("abc"), None);
        assert_eq!(parse_range_string("1-a"), None);
        assert_eq!(parse_range_string("a-b"), None);
        assert_eq!(parse_range_string("-abc"), None);
        assert_eq!(parse_range_string("1-2-3"), None);
    }

    /// 官方 `Int32Range.UnmarshalJSON`：先试 `string`，再试 `int32`；数字超出 i32 直接
    /// 落到 `Invalid integer range`（字符串形态由 `ParseRangeString` 解析后截断）。
    #[test]
    fn int32_range_rejects_out_of_range_number() {
        let parsed: Result<RangeConfig, _> = serde_json::from_str("2147483647");
        let v = parsed.expect("i32 上界合法");
        assert_eq!((v.from, v.to), (2147483647, 2147483647));
        let parsed: Result<RangeConfig, _> = serde_json::from_str("-2147483648");
        assert_eq!(parsed.expect("i32 下界合法").from, -2147483648);

        for bad in [
            "2147483648",
            "-2147483649",
            "4294967296",
            "5.5",
            "true",
            "[1]",
        ] {
            let e = serde_json::from_str::<RangeConfig>(bad).expect_err(bad);
            assert_eq!(e.to_string(), INVALID_INT_RANGE, "{bad}");
        }
        // 字符串形态：int64 范围内都接受（再按 i32 截断），与官方一致。
        let parsed: Result<RangeConfig, _> = serde_json::from_str("\"4294967296\"");
        assert_eq!(parsed.expect("字符串超界仍接受").from, 0);
    }
}

#[cfg(test)]
mod util_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_uuid_accepts_dashed_and_plain_hex() {
        // 标准带连字符 UUID。
        let u = parse_uuid("12345678-1234-1234-1234-123456789abc").unwrap();
        assert_eq!(
            u,
            [
                0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x56, 0x78,
                0x9a, 0xbc,
            ]
        );
        // 无连字符 32 hex（含大写）。
        let u2 = parse_uuid("12345678123412341234123456789ABC").unwrap();
        assert_eq!(u2, u);
        // 非法 hex 与长度不对。
        assert!(parse_uuid("zzzzzzzz-1234-1234-1234-123456789abc").is_err());
        assert!(parse_uuid("12345678-1234-1234-1234-123456789ab").is_err());
    }

    #[test]
    fn parse_reality_keys_accept_hex_and_base64url() {
        // 64 位 hex 走 hex 分支。
        let hexkey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let k = parse_reality_pubkey(hexkey).unwrap();
        assert_eq!(k[0], 0x01);
        assert_eq!(k[31], 0xef);
        // privkey 与 pubkey 同格式（均为 32 字节）。
        assert_eq!(parse_reality_privkey(hexkey).unwrap(), k);
        // URL_SAFE_NO_PAD base64（32 字节）。
        use base64::Engine;
        let raw = [0xABu8; 32];
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(parse_reality_pubkey(&b64).unwrap(), raw);
        // 标准 base64 带 padding 也能解码。
        let std = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(parse_reality_pubkey(&std).unwrap(), raw);
        // 首尾空白与尾部 '=' 被裁剪。
        assert_eq!(parse_reality_pubkey(&format!("  {b64}  ")).unwrap(), raw);
        // 解码后长度不是 32 字节。
        assert!(parse_reality_pubkey("AAAA").is_err());
        // 空串同样长度不足。
        assert!(parse_reality_pubkey("").is_err());
    }

    #[test]
    fn observatory_duration_span_follows_key_order() {
        // pingConfig 内 duration 排在其它字段之前：返回 duration 错及其值偏移。
        let t = r#"{"burstObservatory":{"pingConfig":{"timeout":{},"destination":65536}}}"#;
        let (pos, msg) = observatory_duration_span(t).unwrap();
        assert_eq!(msg, "invalid duration: map[]");
        assert_eq!(&t[pos..pos + 2], "{}");
        // duration 排在后面：span 扫描仍返回它，由调用方按偏移比较后让类型错优先。
        let t2 = r#"{"burstObservatory":{"pingConfig":{"destination":65536,"timeout":{}}}}"#;
        let (p2, _) = observatory_duration_span(t2).unwrap();
        assert!(p2 > t2.find("65536").unwrap());
        // 合法 duration 无错误。
        assert!(observatory_duration_span(
            r#"{"burstObservatory":{"pingConfig":{"destination":"u","timeout":"5s"}}}"#
        )
        .is_none());
        let (p3, m3) =
            observatory_duration_span(r#"{"observatory":{"probeInterval":123}}"#).unwrap();
        assert_eq!(m3, "invalid duration: 123");
        assert_eq!(
            &r#"{"observatory":{"probeInterval":123}}"#[p3..p3 + 3],
            "123"
        );
    }

    #[test]
    fn observatory_decode_error_only_flags_bad_durations() {
        // 无观察器配置。
        assert_eq!(observatory_decode_error(&json!({})), None);
        assert_eq!(observatory_decode_error(&json!([1, 2])), None);
        // 合法 duration 不报错。
        assert_eq!(
            observatory_decode_error(&json!({"observatory": {"probeInterval": "10s"}})),
            None
        );
        assert_eq!(
            observatory_decode_error(&json!({
                "burstObservatory": {"pingConfig": {"interval": "1m"}}
            })),
            None
        );
        // observatory 非法 duration 文案。
        assert!(
            observatory_decode_error(&json!({"observatory": {"probeInterval": "nope"}})).is_some()
        );
        // observatory 只校验 probeInterval；interval 是未知字段，官方忽略。
        assert_eq!(
            observatory_decode_error(&json!({"observatory": {"interval": 123}})),
            None
        );
        // duration 字段非字符串（数字）。
        assert!(
            observatory_decode_error(&json!({"observatory": {"probeInterval": 123}})).is_some()
        );
        // burstObservatory.pingConfig.interval 非法。
        assert!(observatory_decode_error(&json!({
            "burstObservatory": {"pingConfig": {"interval": "bad"}}
        }))
        .is_some());
        // observatory 不是对象时跳过（不 panic）。
        assert_eq!(observatory_decode_error(&json!({"observatory": "x"})), None);
    }
}

#[cfg(test)]
mod config_spec_accessors_gap_tests {
    use super::*;

    #[test]
    fn address_value_one_and_many_accessors() {
        let one = AddressValue::One("1.2.3.4".to_string());
        assert_eq!(one.all(), vec!["1.2.3.4".to_string()]);
        assert_eq!(one.list(), vec!["1.2.3.4".to_string()]);
        assert_eq!(one.text(), Some("1.2.3.4".to_string()));
        assert_eq!(one.text_or_empty(), "1.2.3.4");

        let many = AddressValue::Many(vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]);
        assert_eq!(
            many.all(),
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
        assert_eq!(
            many.list(),
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
        assert_eq!(many.text(), Some("1.1.1.1".to_string()));
        assert_eq!(many.text_or_empty(), "1.1.1.1");

        // 空数组：text 为 None，text_or_empty 回落空串，all/list 为空。
        let empty = AddressValue::Many(vec![]);
        assert_eq!(empty.text(), None);
        assert_eq!(empty.text_or_empty(), "");
        assert!(empty.all().is_empty());
        assert!(empty.list().is_empty());
    }

    #[test]
    fn network_spec_one_splits_trims_and_filters() {
        let one = NetworkSpec::One("tcp, udp".to_string());
        assert_eq!(one.all(), vec!["tcp", "udp"]);

        // 多余空白与空段被 trim/过滤。
        let messy = NetworkSpec::One(" tcp ,  udp ,, ".to_string());
        assert_eq!(messy.all(), vec!["tcp", "udp"]);

        let single = NetworkSpec::One("tcp".to_string());
        assert_eq!(single.all(), vec!["tcp"]);

        let many = NetworkSpec::Many(vec!["tcp".to_string(), "udp".to_string()]);
        assert_eq!(many.all(), vec!["tcp", "udp"]);
    }

    #[test]
    fn port_spec_text_renders_number_and_preserves_string() {
        assert_eq!(PortSpec::One(53).text(), "53");
        assert_eq!(PortSpec::One(70000).text(), "70000"); // u32 原样渲染
        assert_eq!(PortSpec::Text("1000-2000".to_string()).text(), "1000-2000");
        assert_eq!(PortSpec::Text("443".to_string()).text(), "443");
    }

    #[test]
    fn address_value_untagged_deserialization() {
        let one: AddressValue = serde_json::from_str(r#""1.2.3.4""#).unwrap();
        assert!(matches!(one, AddressValue::One(_)));
        let many: AddressValue = serde_json::from_str(r#"["1.1.1.1","8.8.8.8"]"#).unwrap();
        assert!(matches!(many, AddressValue::Many(_)));
    }

    #[test]
    fn network_and_port_spec_untagged_deserialization() {
        let n: NetworkSpec = serde_json::from_str(r#""tcp,udp""#).unwrap();
        assert_eq!(n.all(), vec!["tcp", "udp"]);
        let nm: NetworkSpec = serde_json::from_str(r#"["tcp","udp"]"#).unwrap();
        assert_eq!(nm.all(), vec!["tcp", "udp"]);

        // JSON 数字走 One(u32)，字符串走 Text。
        let p: PortSpec = serde_json::from_str("53").unwrap();
        assert_eq!(p.text(), "53");
        let pt: PortSpec = serde_json::from_str(r#""1000-2000""#).unwrap();
        assert_eq!(pt.text(), "1000-2000");
    }
}

#[cfg(test)]
mod duration_field_gap_tests {
    use super::*;

    fn map_of(pairs: &[(&str, serde_json::Value)]) -> serde_json::Map<String, serde_json::Value> {
        let mut m = serde_json::Map::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), v.clone());
        }
        m
    }

    /// observatory 段的 duration 字段白名单。
    const OBS_KEYS: &[&str] = &["probeInterval"];
    /// burstObservatory.pingConfig 的 duration 字段白名单。
    const PING_KEYS: &[&str] = &["interval", "timeout"];

    #[test]
    fn df_ignores_non_target_and_accepts_valid() {
        // 空对象与非目标键都不校验（observatory 段没有 interval/timeout 字段）。
        assert_eq!(duration_field(&serde_json::Map::new(), OBS_KEYS), None);
        let other = map_of(&[("other", serde_json::json!("10s"))]);
        assert_eq!(duration_field(&other, OBS_KEYS), None);
        let stray = map_of(&[
            ("interval", serde_json::json!("nope")),
            ("timeout", serde_json::json!(1)),
        ]);
        assert_eq!(duration_field(&stray, OBS_KEYS), None);
        // 各段目标键的合法 duration 字符串均放行。
        let m = map_of(&[("probeInterval", serde_json::json!("10s"))]);
        assert_eq!(duration_field(&m, OBS_KEYS), None);
        for &key in PING_KEYS {
            let m = map_of(&[(key, serde_json::json!("10s"))]);
            assert_eq!(
                duration_field(&m, PING_KEYS),
                None,
                "{key} 合法 duration 应放行"
            );
        }
        let multi = map_of(&[
            ("interval", serde_json::json!("500ms")),
            ("timeout", serde_json::json!("2s")),
        ]);
        assert_eq!(duration_field(&multi, PING_KEYS), None);
    }

    #[test]
    fn df_invalid_string_and_non_string_reported() {
        // 非法 duration 字符串返回 parse_duration 的错误文案。
        let bad = map_of(&[("probeInterval", serde_json::json!("not-a-duration"))]);
        let e = duration_field(&bad, OBS_KEYS).expect("非法 duration 应报错");
        assert!(e.contains("invalid duration"), "{e}");
        // 非字符串值走 `invalid duration: <value>` 前缀。
        let num = map_of(&[("interval", serde_json::json!(123))]);
        let e = duration_field(&num, PING_KEYS).expect("数字应报错");
        assert!(e.starts_with("invalid duration: "), "{e}");
        assert!(e.contains("123"), "{e}");
        let boolean = map_of(&[("timeout", serde_json::json!(true))]);
        let e = duration_field(&boolean, PING_KEYS).expect("布尔应报错");
        assert!(e.contains("true"), "{e}");
        let null = map_of(&[("probeInterval", serde_json::Value::Null)]);
        let e = duration_field(&null, OBS_KEYS).expect("null 应报错");
        assert!(e.contains("<nil>"), "{e}");
    }

    #[test]
    fn duration_out_of_range_number_matches_go_float64_error() {
        // 官方 duration.Duration.UnmarshalJSON 内层 json.Unmarshal 到 float64，
        // 超范围数字报 `at line 1 char <数字长度> > json: cannot unmarshal number …`。
        let text = r#"{"observatory":{"probeInterval":1e999}}"#;
        let (_, msg) = observatory_duration_span(text).expect("应报 float64 类型错");
        assert_eq!(
            msg,
            "at line 1 char 5 > json: cannot unmarshal number 1e999 into Go value of type float64"
        );
        let text = r#"{"burstObservatory":{"pingConfig":{"timeout":1.7976931348623157e309}}}"#;
        let (_, msg) = observatory_duration_span(text).expect("应报 float64 类型错");
        assert!(
            msg.starts_with(
                "at line 1 char 22 > json: cannot unmarshal number 1.7976931348623157e309"
            ),
            "{msg}"
        );
    }

    #[test]
    fn df_valid_key_does_not_mask_later_error() {
        // 合法键先被跳过，后续非法键仍返回错误。
        let m = map_of(&[
            ("interval", serde_json::json!("10s")),
            ("timeout", serde_json::json!(123)),
        ]);
        let e = duration_field(&m, PING_KEYS).expect("后续非字符串应报错");
        assert!(e.starts_with("invalid duration: "), "{e}");
        assert!(e.contains("123"), "{e}");
    }
}

// ================================================================ 宽松解码族（BD-1）

#[cfg(test)]
mod lenient_decoders_gap_tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct WAttrs {
        #[serde(default, deserialize_with = "de_attrs")]
        a: std::collections::BTreeMap<String, Option<String>>,
    }

    #[derive(Deserialize)]
    struct WList {
        #[serde(default, deserialize_with = "de_string_list")]
        v: Vec<String>,
    }

    #[derive(Deserialize)]
    struct WOptList {
        #[serde(default, deserialize_with = "de_opt_string_list")]
        v: Option<Vec<String>>,
    }

    #[derive(Deserialize)]
    struct WAny {
        #[serde(default, deserialize_with = "de_lenient_any")]
        v: Option<serde_json::Value>,
    }

    #[derive(Deserialize)]
    struct WBool {
        #[serde(default, deserialize_with = "de_lenient_bool")]
        v: Option<bool>,
    }

    #[derive(Deserialize)]
    struct WBoolFalse {
        #[serde(default, deserialize_with = "de_lenient_bool_false")]
        v: bool,
    }

    #[derive(Deserialize)]
    struct WString {
        #[serde(default, deserialize_with = "de_lenient_string")]
        v: Option<String>,
    }

    #[derive(Deserialize)]
    struct WStringOrEmpty {
        #[serde(default, deserialize_with = "de_string_or_empty")]
        v: String,
    }

    #[derive(Deserialize)]
    struct WU32 {
        #[serde(default, deserialize_with = "de_lenient_u32")]
        v: Option<u32>,
    }

    #[derive(Deserialize)]
    struct WU64 {
        #[serde(default, deserialize_with = "de_lenient_u64")]
        v: u64,
    }

    #[derive(Deserialize)]
    struct WStrList {
        #[serde(default, deserialize_with = "de_lenient_string_list")]
        v: Vec<String>,
    }

    #[derive(Deserialize)]
    struct WStrMap {
        #[serde(default, deserialize_with = "de_lenient_map")]
        v: std::collections::HashMap<String, String>,
    }

    #[derive(Deserialize)]
    struct WPresent {
        #[serde(default, deserialize_with = "de_present_value")]
        v: Option<serde_json::Value>,
    }

    fn w<T: for<'de> Deserialize<'de>>(json: serde_json::Value) -> T {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn attrs_absent_is_empty_and_null_values_kept() {
        assert!(w::<WAttrs>(serde_json::json!({})).a.is_empty());
        let x = w::<WAttrs>(serde_json::json!({"a": {"k": "v", "n": null}}));
        assert_eq!(x.a["k"].as_deref(), Some("v"));
        assert_eq!(x.a.len(), 2);
        assert!(x.a["n"].is_none());
    }

    #[test]
    fn string_list_accepts_one_array_and_null() {
        assert_eq!(w::<WList>(serde_json::json!({"v": "s"})).v, vec!["s"]);
        assert_eq!(
            w::<WList>(serde_json::json!({"v": ["a", null, "b"]})).v,
            vec!["a", "", "b"]
        );
        // 非字符串、非数组不是「空值」，会直接解码失败（由 jsonspan 报官方文案）。
        let bad: Result<WList, _> = serde_json::from_value(serde_json::json!({"v": 1}));
        assert!(bad.is_err());
        assert!(w::<WList>(serde_json::json!({})).v.is_empty());
    }

    #[test]
    fn opt_string_list_keeps_none_vs_empty() {
        let bad: Result<WOptList, _> = serde_json::from_value(serde_json::json!({"v": 1}));
        assert!(bad.is_err());
        assert_eq!(
            w::<WOptList>(serde_json::json!({"v": ["a"]})).v,
            Some(vec!["a".to_string()])
        );
        assert!(w::<WOptList>(serde_json::json!({})).v.is_none());
    }

    #[test]
    fn any_and_present_keep_null_as_some() {
        assert_eq!(
            w::<WAny>(serde_json::json!({"v": null})).v,
            Some(serde_json::Value::Null)
        );
        assert_eq!(
            w::<WPresent>(serde_json::json!({"v": null})).v,
            Some(serde_json::Value::Null)
        );
        assert_eq!(
            w::<WPresent>(serde_json::json!({"v": [1]})).v,
            Some(serde_json::json!([1]))
        );
    }

    #[test]
    fn lenient_bool_variants() {
        assert_eq!(w::<WBool>(serde_json::json!({"v": true})).v, Some(true));
        assert_eq!(w::<WBool>(serde_json::json!({"v": 5})).v, Some(true));
        assert_eq!(w::<WBool>(serde_json::json!({"v": "x"})).v, None);
        assert_eq!(w::<WBool>(serde_json::json!({"v": null})).v, None);
        assert!(!w::<WBoolFalse>(serde_json::json!({"v": null})).v);
        assert!(w::<WBoolFalse>(serde_json::json!({"v": true})).v);
        assert!(!w::<WBoolFalse>(serde_json::json!({})).v);
    }

    #[test]
    fn lenient_string_and_or_empty() {
        assert_eq!(
            w::<WString>(serde_json::json!({"v": "s"})).v,
            Some("s".to_string())
        );
        assert!(w::<WString>(serde_json::json!({"v": 1})).v.is_none());
        assert_eq!(
            w::<WStringOrEmpty>(serde_json::json!({"v": null})).v,
            String::new()
        );
        assert_eq!(
            w::<WStringOrEmpty>(serde_json::json!({"v": "abc"})).v,
            "abc"
        );
    }

    #[test]
    fn lenient_numbers() {
        assert_eq!(w::<WU32>(serde_json::json!({"v": 7})).v, Some(7));
        assert_eq!(w::<WU32>(serde_json::json!({"v": -1})).v, None);
        assert_eq!(w::<WU32>(serde_json::json!({"v": "7"})).v, None);
        assert_eq!(
            w::<WU32>(serde_json::json!({"v": 4294967296u64})).v,
            None,
            "超出 u32 应丢成 None"
        );
        assert_eq!(w::<WU64>(serde_json::json!({"v": null})).v, 0);
        assert_eq!(w::<WU64>(serde_json::json!({"v": 9})).v, 9);
    }

    #[test]
    fn lenient_lists_and_maps_skip_bad_elements() {
        assert_eq!(
            w::<WStrList>(serde_json::json!({"v": ["a", 1, "b"]})).v,
            vec!["a", "b"]
        );
        // 官方 `StringList` 也收单个字符串（按 `,` 拆），不再是「非数组丢空」。
        assert_eq!(w::<WStrList>(serde_json::json!({"v": "a"})).v, vec!["a"]);
        assert_eq!(
            w::<WStrList>(serde_json::json!({"v": "a,b"})).v,
            vec!["a", "b"]
        );
        let m = w::<WStrMap>(serde_json::json!({"v": {"a": "1", "b": 2}})).v;
        assert_eq!(m.len(), 1);
        assert_eq!(m["a"], "1");
    }
}

// ================================================================ 宽松解码族：结构体元素与映射（BD-2）

#[cfg(test)]
mod lenient_struct_decoders_gap_tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct WBuffer {
        #[serde(default, deserialize_with = "de_lenient_buffer")]
        v: Option<KcpBufferSize>,
    }

    #[derive(Deserialize)]
    struct WHappy {
        #[serde(default, deserialize_with = "de_lenient_happy")]
        v: Option<HappyEyeballs>,
    }

    #[derive(Deserialize)]
    struct WCustomVec {
        #[serde(default, deserialize_with = "de_lenient_custom_vec")]
        v: Vec<CustomSockopt>,
    }

    #[derive(Deserialize)]
    struct WStrMap {
        #[serde(default, deserialize_with = "de_lenient_str_map")]
        v: Option<std::collections::HashMap<String, String>>,
    }

    fn w<T: for<'de> Deserialize<'de>>(json: serde_json::Value) -> T {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn buffer_object_only() {
        let x = w::<WBuffer>(serde_json::json!({"v": {"size": 32}}));
        assert_eq!(x.v.unwrap().size, 32);
        assert!(w::<WBuffer>(serde_json::json!({"v": 32})).v.is_none());
        assert!(w::<WBuffer>(serde_json::json!({})).v.is_none());
        assert!(w::<WBuffer>(serde_json::json!({"v": null})).v.is_none());
    }

    #[test]
    fn happy_defaults_and_rejects_non_object() {
        let x = w::<WHappy>(serde_json::json!({"v": {}})).v.unwrap();
        assert!(!x.prioritize_ipv6);
        assert_eq!(x.interleave, he_interleave());
        assert_eq!(x.try_delay_ms, 0);
        assert_eq!(x.max_concurrent_try, he_max_try());

        let y = w::<WHappy>(serde_json::json!({"v": {"prioritizeIPv6": true, "tryDelayMs": 30}}))
            .v
            .unwrap();
        assert!(y.prioritize_ipv6);
        assert_eq!(y.try_delay_ms, 30);

        assert!(w::<WHappy>(serde_json::json!({"v": "on"})).v.is_none());
        assert!(w::<WHappy>(serde_json::json!({})).v.is_none());
    }

    #[test]
    fn custom_vec_normalizes_key_case() {
        let x = w::<WCustomVec>(serde_json::json!({
            "v": [
                {"SYSTEM": "linux", "NETWORK": "tcp", "LEVEL": "6", "OPT": "1", "VALUE": "x", "TYPE": "int"},
                {"system": "windows", "type": "str", "value": "y"},
                42
            ]
        }));
        assert_eq!(x.v.len(), 2, "非对象元素应被跳过");
        assert_eq!(x.v[0].system, "linux");
        assert_eq!(x.v[0].network, "tcp");
        assert_eq!(x.v[0].level, "6");
        assert_eq!(x.v[0].opt, "1");
        assert_eq!(x.v[0].value, "x");
        assert_eq!(x.v[0].kind, "int");
        assert_eq!(x.v[1].system, "windows");
        assert_eq!(x.v[1].kind, "str");
    }

    #[test]
    fn custom_vec_non_array_is_empty() {
        assert!(w::<WCustomVec>(serde_json::json!({"v": {"system": "x"}}))
            .v
            .is_empty());
        assert!(w::<WCustomVec>(serde_json::json!({})).v.is_empty());
    }

    #[test]
    fn str_map_null_becomes_empty() {
        let m = w::<WStrMap>(serde_json::json!({"v": {"a": "1", "b": null}}))
            .v
            .unwrap();
        assert_eq!(m["a"], "1");
        assert_eq!(m["b"], "");
        let got: Result<WStrMap, _> = serde_json::from_value(serde_json::json!({"v": {"c": 3}}));
        assert!(got.is_err(), "非字符串值应触发解码错误");
    }
}

// ================================================================ 宽松解码：标量表（BJ-1）

#[cfg(test)]
mod lenient_scalar_tests {
    use super::*;

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct BoolOpt {
        #[serde(default, deserialize_with = "de_lenient_bool")]
        v: Option<bool>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct BoolPlain {
        #[serde(default, deserialize_with = "de_lenient_bool_plain")]
        v: bool,
    }

    #[derive(serde::Deserialize, Debug)]
    struct BoolFalse {
        #[serde(default = "default_false", deserialize_with = "de_lenient_bool_false")]
        v: bool,
    }

    fn default_false() -> bool {
        false
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct StrOpt {
        #[serde(default, deserialize_with = "de_lenient_string")]
        v: Option<String>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct StrZero {
        #[serde(default, deserialize_with = "de_lenient_string_zero")]
        v: String,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct StrList {
        #[serde(default, deserialize_with = "de_lenient_string_list")]
        v: Vec<String>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct StrListOpt {
        #[serde(default, deserialize_with = "de_opt_string_list")]
        v: Option<Vec<String>>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct I32Opt {
        #[serde(default, deserialize_with = "de_lenient_i32")]
        v: Option<i32>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct I32Zero {
        #[serde(default, deserialize_with = "de_lenient_i32_zero")]
        v: i32,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct I64Opt {
        #[serde(default, deserialize_with = "de_lenient_i64")]
        v: Option<i64>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct U16Zero {
        #[serde(default, deserialize_with = "de_lenient_u16_zero")]
        v: u16,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct U32Opt {
        #[serde(default, deserialize_with = "de_lenient_u32")]
        v: Option<u32>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct U64Plain {
        #[serde(default, deserialize_with = "de_lenient_u64")]
        v: u64,
    }

    fn parse<T: serde::de::DeserializeOwned>(s: &str) -> T {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn bool_family() {
        assert_eq!(parse::<BoolOpt>(r#"{"v":true}"#).v, Some(true));
        assert_eq!(parse::<BoolOpt>(r#"{"v":false}"#).v, Some(false));
        assert_eq!(
            parse::<BoolOpt>(r#"{"v":1}"#).v,
            Some(true),
            "数字一律当 true"
        );
        assert_eq!(parse::<BoolOpt>(r#"{"v":0}"#).v, Some(true));
        assert_eq!(
            parse::<BoolOpt>(r#"{"v":"true"}"#).v,
            None,
            "字符串不当布尔"
        );
        assert_eq!(parse::<BoolOpt>(r#"{"v":null}"#).v, None);
        assert_eq!(parse::<BoolOpt>(r#"{}"#).v, None);

        assert!(parse::<BoolPlain>(r#"{"v":1}"#).v);
        assert!(!parse::<BoolPlain>(r#"{"v":"x"}"#).v);
        assert!(!parse::<BoolPlain>(r#"{}"#).v);

        assert!(parse::<BoolFalse>(r#"{"v":true}"#).v);
        assert!(!parse::<BoolFalse>(r#"{"v":null}"#).v, "null → false");
        assert!(!parse::<BoolFalse>(r#"{}"#).v);
        assert!(
            serde_json::from_str::<BoolFalse>(r#"{"v":1}"#).is_err(),
            "该解码器不做数字兜底，交给 serde 报错"
        );
    }

    #[test]
    fn string_family() {
        assert_eq!(parse::<StrOpt>(r#"{"v":"s"}"#).v, Some("s".into()));
        assert_eq!(parse::<StrOpt>(r#"{"v":5}"#).v, None, "非字符串丢成 None");
        assert_eq!(parse::<StrOpt>(r#"{"v":null}"#).v, None);

        assert_eq!(parse::<StrZero>(r#"{"v":"s"}"#).v, "s");
        assert_eq!(parse::<StrZero>(r#"{"v":5}"#).v, "");
        assert_eq!(parse::<StrZero>(r#"{"v":null}"#).v, "");
        assert_eq!(parse::<StrZero>(r#"{}"#).v, "");
    }

    #[test]
    fn string_list_family() {
        assert_eq!(
            parse::<StrList>(r#"{"v":["a",1,"b",null]}"#).v,
            vec!["a", "b", ""],
            "数字元素交给 jsonspan 预检；null 按 Go 零值保留成空串"
        );
        assert_eq!(
            parse::<StrList>(r#"{"v":"a"}"#).v,
            vec!["a"],
            "单字符串按 `,` 拆（官方 `StringList`）"
        );
        assert_eq!(parse::<StrList>(r#"{"v":"a,b"}"#).v, vec!["a", "b"]);
        assert_eq!(
            parse::<StrList>(r#"{"v":""}"#).v,
            vec![""],
            "空串拆出一个空元素"
        );
        assert!(parse::<StrList>(r#"{"v":null}"#).v.is_empty());

        assert_eq!(
            parse::<StrListOpt>(r#"{"v":"a"}"#).v,
            Some(vec!["a".into()])
        );
        assert_eq!(
            parse::<StrListOpt>(r#"{"v":[null,"b"]}"#).v,
            Some(vec!["".into(), "b".into()]),
            "null 元素按空串"
        );
        assert_eq!(parse::<StrListOpt>(r#"{"v":null}"#).v, None);
        assert_eq!(parse::<StrListOpt>(r#"{}"#).v, None);
    }

    #[test]
    fn integer_family() {
        assert_eq!(parse::<I32Opt>(r#"{"v":5}"#).v, Some(5));
        assert_eq!(parse::<I32Opt>(r#"{"v":-5}"#).v, Some(-5));
        assert_eq!(
            parse::<I32Opt>(r#"{"v":2147483648}"#).v,
            None,
            "越界丢 None"
        );
        assert_eq!(parse::<I32Opt>(r#"{"v":1.5}"#).v, None, "小数不是整数");
        assert_eq!(parse::<I32Zero>(r#"{"v":null}"#).v, 0);
        assert_eq!(parse::<I32Zero>(r#"{"v":7}"#).v, 7);

        assert_eq!(parse::<I64Opt>(r#"{"v":-1}"#).v, Some(-1));
        assert_eq!(
            parse::<I64Opt>(r#"{"v":18446744073709551615}"#).v,
            None,
            "超出 i64 上界"
        );
        assert_eq!(parse::<I64Opt>(r#"{"v":true}"#).v, None);

        assert_eq!(parse::<U64Plain>(r#"{"v":7}"#).v, 7);
        assert_eq!(parse::<U64Plain>(r#"{"v":null}"#).v, 0);

        assert_eq!(parse::<U32Opt>(r#"{"v":5}"#).v, Some(5));
        assert_eq!(parse::<U32Opt>(r#"{"v":4294967296}"#).v, None);
        assert_eq!(parse::<U32Opt>(r#"{"v":"5"}"#).v, None);

        assert_eq!(parse::<U16Zero>(r#"{"v":70000}"#).v, 70000u64 as u16);
        assert_eq!(parse::<U16Zero>(r#"{"v":null}"#).v, 0);
        assert_eq!(parse::<U16Zero>(r#"{"v":-1}"#).v, 0);
    }
}

// ================================================================ 宽松解码：容器与子结构（BJ-2）

#[cfg(test)]
mod lenient_container_tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct AnyOpt {
        #[serde(default, deserialize_with = "de_lenient_any")]
        v: Option<serde_json::Value>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct PresentOpt {
        #[serde(default, deserialize_with = "de_present_value")]
        v: Option<serde_json::Value>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct StrMap {
        #[serde(default, deserialize_with = "de_lenient_map")]
        v: HashMap<String, String>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct StrMapOpt {
        #[serde(default, deserialize_with = "de_lenient_str_map")]
        v: Option<HashMap<String, String>>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct BufferOpt {
        #[serde(default, deserialize_with = "de_lenient_buffer")]
        v: Option<KcpBufferSize>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct HappyOpt {
        #[serde(default, deserialize_with = "de_lenient_happy")]
        v: Option<HappyEyeballs>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct WarpOpt {
        #[serde(default, deserialize_with = "de_lenient_warp")]
        v: Option<MasqueWarpSettings>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct SockoptVec {
        #[serde(default, deserialize_with = "de_lenient_custom_vec")]
        v: Vec<CustomSockopt>,
    }

    fn parse<T: serde::de::DeserializeOwned>(s: &str) -> T {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn any_and_present_value_keep_raw() {
        assert_eq!(
            parse::<AnyOpt>(r#"{"v":{"a":1}}"#).v,
            Some(serde_json::json!({"a": 1}))
        );
        assert_eq!(
            parse::<AnyOpt>(r#"{"v":null}"#).v,
            Some(serde_json::Value::Null),
            "带 deserialize_with 时 null 也会进解码器，保留成 Null"
        );
        assert_eq!(
            parse::<PresentOpt>(r#"{"v":null}"#).v,
            Some(serde_json::Value::Null),
            "present_value 保留 null"
        );
        assert_eq!(
            parse::<PresentOpt>(r#"{"v":"s"}"#).v,
            Some(serde_json::json!("s"))
        );
    }

    #[test]
    fn str_map_families() {
        let m = parse::<StrMap>(r#"{"v":{"a":"1","b":2,"c":null}}"#).v;
        assert_eq!(m.get("a").map(String::as_str), Some("1"));
        assert!(!m.contains_key("b"), "非字符串值跳过");
        assert!(!m.contains_key("c"));
        assert!(parse::<StrMap>(r#"{"v":[]}"#).v.is_empty());
        assert!(parse::<StrMap>(r#"{}"#).v.is_empty());

        let o = parse::<StrMapOpt>(r#"{"v":{"a":"1","b":null}}"#).v.unwrap();
        assert_eq!(o.get("b").map(String::as_str), Some(""), "null 值按空串");
        assert_eq!(parse::<StrMapOpt>(r#"{"v":null}"#).v, None);
        assert!(
            serde_json::from_str::<StrMapOpt>(r#"{"v":{"a":1}}"#).is_err(),
            "非字符串值直接报错"
        );
    }

    #[test]
    fn buffer_only_accepts_objects() {
        let b = parse::<BufferOpt>(r#"{"v":{"size":1024}}"#).v.unwrap();
        assert_eq!(b.size, 1024);
        assert!(
            parse::<BufferOpt>(r#"{"v":1024}"#).v.is_none(),
            "非对象丢弃"
        );
        assert!(parse::<BufferOpt>(r#"{"v":null}"#).v.is_none());
        assert!(parse::<BufferOpt>(r#"{}"#).v.is_none());
    }

    #[test]
    fn happy_and_warp_reject_bad_shapes() {
        let h = parse::<HappyOpt>(r#"{"v":{"interleave":2,"maxConcurrentTry":3}}"#)
            .v
            .unwrap();
        assert_eq!(h.interleave, 2);
        assert_eq!(h.max_concurrent_try, 3);
        assert!(
            parse::<HappyOpt>(r#"{"v":{"interleave":"x"}}"#).v.is_none(),
            "解析失败静默丢弃，交给 jsonspan 报文案"
        );
        assert!(parse::<HappyOpt>(r#"{"v":1}"#).v.is_none());

        let w = parse::<WarpOpt>(r#"{"v":{"privateKey":"a","publicKey":"b"}}"#)
            .v
            .unwrap();
        assert_eq!(w.private_key.as_deref(), Some("a"));
        assert!(parse::<WarpOpt>(r#"{"v":{"address":"x"}}"#).v.is_none());
        assert!(parse::<WarpOpt>(r#"{"v":[]}"#).v.is_none());
    }

    #[test]
    fn custom_vec_normalizes_keys() {
        let list = parse::<SockoptVec>(
            r#"{"v":[{"TYPE":"int","OPT":"SO_KEEPALIVE","VALUE":"1"},{"opt": 5},3]}"#,
        )
        .v;
        assert_eq!(list.len(), 1, "对象解析失败与非对象元素都跳过");
        assert_eq!(list[0].kind, "int");
        assert_eq!(list[0].opt, "SO_KEEPALIVE");
        assert_eq!(list[0].value, "1");

        assert!(parse::<SockoptVec>(r#"{"v":{}}"#).v.is_empty());
        assert!(parse::<SockoptVec>(r#"{"v":null}"#).v.is_empty());
    }
}

// ================================================================ 宽松解码：列表与端口（BJ-3）

#[cfg(test)]
mod lenient_list_port_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(serde::Deserialize, Debug)]
    struct StrList {
        #[serde(default, deserialize_with = "de_string_list")]
        v: Vec<String>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct PortRange {
        #[serde(default, deserialize_with = "de_port_range")]
        v: Option<String>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct InboundPort {
        #[serde(default, deserialize_with = "de_opt_inbound_port")]
        v: Option<u16>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct FbDest {
        #[serde(default, deserialize_with = "de_fallback_dest")]
        v: String,
    }

    #[derive(serde::Deserialize, Debug)]
    struct Attrs {
        #[serde(default, deserialize_with = "de_attrs")]
        v: BTreeMap<String, Option<String>>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct Levels {
        #[serde(default, deserialize_with = "de_nullable_levels")]
        v: HashMap<String, LevelPolicySettings>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct Inbounds {
        #[serde(default, deserialize_with = "de_null_vec_inbounds")]
        v: Vec<Inbound>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct Outbounds {
        #[serde(default, deserialize_with = "de_null_vec_outbounds")]
        v: Vec<Outbound>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct Rules {
        #[serde(default, deserialize_with = "de_null_vec_rules")]
        v: Vec<RoutingRule>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct Users {
        #[serde(default, deserialize_with = "de_null_vec_users")]
        v: Vec<User>,
    }

    #[derive(serde::Deserialize, Debug)]
    struct Servers {
        #[serde(default, deserialize_with = "de_null_vec_servers")]
        v: Vec<serde_json::Value>,
    }

    fn parse<T: serde::de::DeserializeOwned>(s: &str) -> T {
        serde_json::from_str(s).unwrap()
    }

    fn err_of<T: serde::de::DeserializeOwned + std::fmt::Debug>(s: &str) -> String {
        serde_json::from_str::<T>(s).unwrap_err().to_string()
    }

    #[test]
    fn string_list_accepts_single_and_array() {
        assert_eq!(parse::<StrList>(r#"{"v":"a"}"#).v, vec!["a"]);
        assert_eq!(
            parse::<StrList>(r#"{"v":["a",null,"b"]}"#).v,
            vec!["a", "", "b"],
            "null 元素按空串"
        );
        assert!(parse::<StrList>(r#"{"v":null}"#).v.is_empty());
        assert!(
            serde_json::from_str::<StrList>(r#"{"v":1}"#).is_err(),
            "标量既不是字符串也不是数组时直接报错，由 jsonspan 给官方文案"
        );
    }

    #[test]
    fn port_range_stringifies_numbers() {
        assert_eq!(parse::<PortRange>(r#"{"v":8080}"#).v, Some("8080".into()));
        assert_eq!(
            parse::<PortRange>(r#"{"v":"1000-2000"}"#).v,
            Some("1000-2000".into())
        );
        assert_eq!(parse::<PortRange>(r#"{"v":null}"#).v, None);
        assert_eq!(parse::<PortRange>(r#"{"v":true}"#).v, None);
    }

    #[test]
    fn inbound_port_takes_first_segment() {
        assert_eq!(parse::<InboundPort>(r#"{"v":1080}"#).v, Some(1080));
        assert_eq!(
            parse::<InboundPort>(r#"{"v":70000}"#).v,
            Some(65535),
            "数字按 65535 封顶"
        );
        assert_eq!(
            parse::<InboundPort>(r#"{"v":"1080-1090,2000"}"#).v,
            Some(1080),
            "串只取第一段"
        );
        assert_eq!(parse::<InboundPort>(r#"{"v":"abc"}"#).v, Some(0));
        assert_eq!(parse::<InboundPort>(r#"{"v":null}"#).v, None);
        assert_eq!(parse::<InboundPort>(r#"{"v":{}}"#).v, None);
    }

    #[test]
    fn fallback_dest_normalizes_ports() {
        assert_eq!(
            parse::<FbDest>(r#"{"v":8080}"#).v,
            "localhost:8080",
            "纯端口补 localhost"
        );
        assert_eq!(parse::<FbDest>(r#"{"v":"127.0.0.1:80"}"#).v, "127.0.0.1:80");
        // 越界与非法形态都解成空串，交给 Build 期统一文案。
        assert_eq!(parse::<FbDest>(r#"{"v":70000}"#).v, "");
        assert_eq!(parse::<FbDest>(r#"{"v":{}}"#).v, "");
        assert_eq!(parse::<FbDest>(r#"{"v":-1}"#).v, "");
    }

    #[test]
    fn attrs_keep_null_values() {
        let a = parse::<Attrs>(r#"{"v":{"a":"1","b":null}}"#).v;
        assert_eq!(a.get("a"), Some(&Some("1".to_string())));
        assert_eq!(a.get("b"), Some(&None));
        assert!(parse::<Attrs>(r#"{"v":null}"#).v.is_empty());
    }

    #[test]
    fn nullable_levels_fill_defaults() {
        let l = parse::<Levels>(r#"{"v":{"0":null,"1":{"statsUserUplink":true}}}"#).v;
        assert_eq!(l.len(), 2);
        assert!(!l["0"].stats_user_uplink, "null 级别填默认值");
        assert!(l["1"].stats_user_uplink);
        assert!(parse::<Levels>(r#"{"v":null}"#).v.is_empty());
    }

    #[test]
    fn null_vecs_tolerate_null_entries() {
        assert_eq!(parse::<Inbounds>(r#"{"v":[null,null]}"#).v.len(), 2);
        assert!(parse::<Inbounds>(r#"{"v":null}"#).v.is_empty());
        assert_eq!(
            parse::<Outbounds>(r#"{"v":[{"protocol":"freedom"},null]}"#)
                .v
                .len(),
            2
        );
        assert!(parse::<Outbounds>(r#"{}"#).v.is_empty());
        assert!(parse::<Rules>(r#"{"v":null}"#).v.is_empty());
        assert_eq!(
            parse::<Users>(r#"{"v":[null,{"email":"a@b"}]}"#).v.len(),
            1,
            "null 用户被丢弃"
        );
        assert!(parse::<Users>(r#"{"v":null}"#).v.is_empty());
        assert_eq!(
            parse::<Servers>(r#"{"v":[null,{"address":"1.1.1.1"}]}"#)
                .v
                .len(),
            2,
            "servers 保留原始 JSON，null 不丢"
        );
        assert!(parse::<Servers>(r#"{"v":null}"#).v.is_empty());
    }
}

// ================================================================ 宽松解码：杂项辅助（BJ-4）

#[cfg(test)]
mod lenient_misc_tests {
    use super::*;

    #[derive(serde::Deserialize, Debug)]
    struct StrOrEmpty {
        #[serde(default, deserialize_with = "de_string_or_empty")]
        v: String,
    }

    #[derive(serde::Deserialize, Debug)]
    struct OptStrLenient {
        #[serde(default, deserialize_with = "de_opt_string_lenient")]
        v: Option<String>,
    }

    #[test]
    fn string_or_empty_folds_null() {
        let s: StrOrEmpty = serde_json::from_str(r#"{"v":null}"#).unwrap();
        assert_eq!(s.v, "");
        let s: StrOrEmpty = serde_json::from_str(r#"{"v":"x"}"#).unwrap();
        assert_eq!(s.v, "x");
        let s: StrOrEmpty = serde_json::from_str("{}").unwrap();
        assert_eq!(s.v, "");
        assert!(
            serde_json::from_str::<StrOrEmpty>(r#"{"v":5}"#).is_err(),
            "非字符串不兜底"
        );
    }

    #[test]
    fn opt_string_lenient_accepts_any_shape() {
        let s: OptStrLenient = serde_json::from_str(r#"{"v":"q"}"#).unwrap();
        assert_eq!(s.v.as_deref(), Some("q"));
        let s: OptStrLenient = serde_json::from_str(r#"{"v":5}"#).unwrap();
        assert!(s.v.is_none(), "非字符串（数字/bool）一律 None，不报错");
        let s: OptStrLenient = serde_json::from_str(r#"{"v":null}"#).unwrap();
        assert!(s.v.is_none());
        let s: OptStrLenient = serde_json::from_str(r#"{"v":{"a":1}}"#).unwrap();
        assert!(s.v.is_none());
    }

    #[test]
    fn range_from_json_forms() {
        use serde_json::json;
        assert_eq!(range_from_json(&json!("10-20")), Some((10, 20)));
        assert_eq!(range_from_json(&json!("42")), Some((42, 42)));
        assert_eq!(range_from_json(&json!(7)), Some((7, 7)));
        assert_eq!(range_from_json(&json!("abc")), None);
        assert_eq!(range_from_json(&json!(null)), None);
        assert_eq!(range_from_json(&json!(1.5)), None);
        assert_eq!(range_from_json(&json!([1, 2])), None);
    }

    #[test]
    fn available_tun_name_stays_in_range_and_unused() {
        let Some(name) = available_tun_name() else {
            return; // 无 /sys/class/net 的环境下直接给 None 也是合法行为。
        };
        let digits = name.strip_prefix("utun").expect("Linux 侧前缀是 utun");
        let idx: usize = digits.parse().unwrap();
        assert!((10..=1024).contains(&idx), "下标在 10..=1024：{name}");
        let used: Vec<String> = std::fs::read_dir("/sys/class/net")
            .map(|it| {
                it.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        assert!(!used.contains(&name), "不得与已有网卡重名：{name}");
    }

    #[test]
    fn inbound_port_build_only_filters_other_prefixes() {
        // 端口串非法时 jsonspan 给的是 `infra/conf: invalid port: ...`，
        // 并非 Build 期文案，因此这里必须返回 None。
        let bad =
            r#"{"inbounds":[{"port":"70000","protocol":"socks","settings":{}}],"outbounds":[]}"#;
        assert_eq!(inbound_port_build_only(bad), None);
        let ok = r#"{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[]}"#;
        assert_eq!(inbound_port_build_only(ok), None);
        assert_eq!(inbound_port_build_only("not json"), None);
    }
}

#[cfg(test)]
mod json_position_tests {
    use super::{go_char_lit, strip_position, Config};

    fn err(text: &str) -> String {
        match Config::load_text(text.to_string(), "0.json") {
            Err(e) => e,
            Ok(_) => panic!("这条配置应当报错：{text}"),
        }
    }

    /// strict（`json.Unmarshal`）的错误不带位置串；BOM 按 Go `%q` 转义成 `\ufeff`。
    #[test]
    fn strict_detail_has_no_position_and_bom_is_escaped() {
        assert_eq!(
            strip_position("at line 1 char 2 > invalid character '/' after top-level value"),
            "invalid character '/' after top-level value"
        );
        assert_eq!(strip_position("unexpected EOF"), "unexpected EOF");
        assert_eq!(go_char_lit(Some('\u{feff}')), "'\\ufeff'");
    }

    /// 语法错优先于解码期的类型错：官方 `encoding/json` 的扫描阶段遇语法错直接
    /// 返回，之前 `saveError` 存的类型错被丢掉（`{"log": "a",\n}` 报的是 `}` 的错）。
    #[test]
    fn syntax_error_beats_type_error() {
        let e = err("{\n\"log\": \"a\",\n}\n");
        assert_eq!(
            e,
            "parse 0.json: at line 3 char 1 > invalid character '}' looking for beginning of object key string"
        );
        // 语法合法时类型错照常报出。
        let e = err("{\"log\":\"a\"}");
        assert!(
            e.contains("json: cannot unmarshal string into Go struct field Config.log"),
            "{e}"
        );
    }

    /// `0` 后面紧跟数字：官方 scanner 把 `0` 当完整数字收尾，措辞按容器定
    /// （对象 `after object key:value pair`、数组 `after array element`），
    /// 而不是 serde 的 `invalid number`。
    #[test]
    fn leading_zero_number_follows_go_state_rule() {
        let cases = [
            (
                r#"{"a":01}"#,
                "at line 1 char 7 > invalid character '1' after object key:value pair",
            ),
            (
                r#"{"a":-01}"#,
                "at line 1 char 8 > invalid character '1' after object key:value pair",
            ),
            (
                r#"{"a":00}"#,
                "at line 1 char 7 > invalid character '0' after object key:value pair",
            ),
            (
                r#"{"a":[1,01]}"#,
                "at line 1 char 10 > invalid character '1' after array element",
            ),
        ];
        for (text, want) in cases {
            let e = err(text);
            assert_eq!(e, format!("parse 0.json: {want}"), "{text}");
        }
        // `0` 后面的 `.` 能继续这个数字，属于合法输入，不能被上面这条规则误伤
        // （`Config::load_text` 对未知字段是宽松的，所以这里是 Ok 而不是某个错误文案）。
        assert!(
            Config::load_text(r#"{"a":0.01}"#.to_string(), "0.json").is_ok(),
            "`{{\"a\":0.01}}` 是合法 JSON，不应报错"
        );
    }

    #[test]
    fn syntax_error_position_follows_go_offset_rule() {
        // 官方 `findOffset` 在 `Offset >= len(b)` 时返回 nil，于是不打印位置；
        // 闭符恰是文件最后一个字节就属于这种情况。
        for t in [r#"{"a":1,}"#, "[1,]", r#"{"inbounds": [}"#] {
            // `load_text` 这一层只带 `parse <path>: ` 前缀，`failed to read config file`
            // 由 loader 包装；这里只关心位置串是否出现。
            let e = err(t);
            assert!(e.contains("invalid character"), "{t} => {e}");
            assert!(!e.contains("at line"), "{t} => {e}");
        }
        // 闭符后面还有内容：照常打印位置，且位置是该字符的 1 起字节偏移。
        let e = err(r#"{"outbounds":[{"protocol":"freedom"},]}"#);
        assert!(e.contains("at line 1 char 38 >"), "{e}");
        let e = err(r#"{"log":{},"outbounds":[{"protocol":"freedom"},]}"#);
        assert!(e.contains("at line 1 char 47 >"), "{e}");
        let e = err(r#"{"a":1,}x"#);
        assert!(e.contains("at line 1 char 8 >"), "{e}");
    }
}

/// settings 反序列化/构建阶段的错误（可让位于更早的流设置构建错误）。
fn settings_like_msg(m: &str) -> bool {
    m.contains("Go value of type conf.")
        || m.contains("Go struct field conf.")
        || m.contains("failed to load inbound detour config for protocol")
        || m.contains("failed to load outbound detour config for protocol")
}

/// 用规范化后的配置逐个跑官方 build 顺序，返回第一个非 settings 类错误。
fn build_probe_error(value: &serde_json::Value) -> Option<String> {
    let mut v = value.clone();
    crate::jsonspan::normalize_struct_keys(&mut v);
    crate::jsonspan::dedupe_xhttp_alias(&mut v);
    for (sec, inbound) in [("inbounds", true), ("outbounds", false)] {
        let Some(arr) = v.get(sec).and_then(|x| x.as_array()) else {
            continue;
        };
        for item in arr {
            let tag = item
                .get("tag")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
            let r = if inbound {
                crate::conf::confpb::build_inbound_for_api(item)
            } else {
                crate::conf::confpb::build_outbound_for_api(item)
            };
            let Err(e) = r else { continue };
            if e.chars().any(|c| c as u32 > 0x2fff) {
                continue; // 本仓自有中文文案，不作为官方措辞采用
            }
            let inner = e.strip_prefix("infra/conf: ").unwrap_or(&e);
            let kind = if inbound { "inbound" } else { "outbound" };
            return Some(format!(
                "infra/conf: failed to build {kind} config with tag {tag} > infra/conf: {inner}"
            ));
        }
    }
    None
}

#[cfg(test)]
mod json_syntax_error_text_tests {
    use super::go_json_syntax_error;

    /// 走真实 serde 错误，取映射后的 Go 文案（无则退回 serde 原文）。
    fn detail(text: &str) -> String {
        let e = serde_json::from_str::<serde_json::Value>(text).expect_err("应当解析失败");
        go_json_syntax_error(text, &e).unwrap_or_else(|| e.to_string())
    }

    #[test]
    fn invalid_escape_reports_whole_sequence() {
        // 官方只对 `\u` 继续吞 4 字节，其余转义只回显 `\` + 该字符。
        assert_eq!(
            detail(r#"{"s": "\q"}"#),
            "at line 1 char 9 > invalid escape sequence `\\q` in string"
        );
        assert_eq!(
            detail(r#"{"s": "\x41"}"#),
            "at line 1 char 9 > invalid escape sequence `\\x` in string"
        );
        assert_eq!(
            detail(r#"{"s": "\uZZZZ"}"#),
            "at line 1 char 13 > invalid escape sequence `\\uZZZZ` in string"
        );
    }

    #[test]
    fn incomplete_literal_reports_expected_char() {
        // 撞到的是输入最后一个字节时官方不带位置（`findOffset` 越界返回 nil）。
        assert_eq!(
            detail(r#"{"n": nul}"#),
            "invalid character '}' in literal null (expecting 'l')"
        );
        assert_eq!(
            detail(r#"{"n": tru}"#),
            "invalid character '}' in literal true (expecting 'e')"
        );
        // 后面还有内容时照常带位置。
        assert_eq!(
            detail(r#"{"log": {"loglevel": nul}}"#),
            "at line 1 char 25 > invalid character '}' in literal null (expecting 'l')"
        );
    }

    #[test]
    fn raw_control_char_in_string_matches_go() {
        // 有短转义形式的控制字符按 Go `%q` 回显；位置指向控制字符本身。
        assert_eq!(
            detail("{\"log\":{\"loglevel\":\"a\tb\"}}"),
            "at line 1 char 22 > invalid character '\\t' in string"
        );
        assert_eq!(
            detail("{\"log\":{\"loglevel\":\"a\u{1}b\"}}"),
            "at line 1 char 22 > invalid character '\\x01' in string"
        );
        // 原始换行：serde 报到下一行行首，Go 的 `findOffset` 撞到 `\n` 本身 → 下一行 char 0。
        assert_eq!(
            detail("{\"log\":{\"loglevel\":\"a\nb\"}}"),
            "at line 2 char 0 > invalid character '\\n' in string"
        );
        // 控制字符恰是输入最后一个字节：`findOffset` 越界，官方不带位置。
        assert_eq!(
            detail("{\"a\":\"x\u{1}"),
            "invalid character '\\x01' in string"
        );
    }

    #[test]
    fn trailing_comma_points_at_outer_bracket() {
        // 闭符要往后找：命中内层 `}` 会把位置算错，官方这里直接不带位置。
        assert_eq!(
            detail(r#"{"log": {"loglevel": "info"},}"#),
            "invalid character '}' looking for beginning of object key string"
        );
    }
}

/// 官方 `Protocol` 在建配置时统一 `strings.ToLower` 查表（`SOCKS`/`Socks` 都能认），
/// 但 `-dump` 保留原文，所以比较走这里、回显仍用字段原文。
impl Inbound {
    pub fn protocol_is(&self, want: &str) -> bool {
        self.protocol.eq_ignore_ascii_case(want)
    }

    pub fn protocol_is_any(&self, wants: &[&str]) -> bool {
        wants.iter().any(|w| self.protocol.eq_ignore_ascii_case(w))
    }

    pub fn protocol_lower(&self) -> String {
        self.protocol.to_ascii_lowercase()
    }
}

impl Outbound {
    pub fn protocol_is(&self, want: &str) -> bool {
        self.protocol.eq_ignore_ascii_case(want)
    }

    pub fn protocol_is_any(&self, wants: &[&str]) -> bool {
        wants.iter().any(|w| self.protocol.eq_ignore_ascii_case(w))
    }

    pub fn protocol_lower(&self) -> String {
        self.protocol.to_ascii_lowercase()
    }
}

#[cfg(test)]
mod protocol_case_tests {
    use super::*;

    fn inbound(proto: &str) -> Inbound {
        Inbound {
            protocol: proto.to_string(),
            ..Default::default()
        }
    }

    fn outbound(proto: &str) -> Outbound {
        Outbound {
            protocol: proto.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn protocol_compare_ignores_ascii_case() {
        assert!(inbound("SOCKS").protocol_is("socks"));
        assert!(inbound("Socks").protocol_is("SOCKS"));
        assert!(inbound("mixed").protocol_is_any(&["socks", "mixed"]));
        assert!(!inbound("vless").protocol_is("socks"));
        assert_eq!(inbound("Socks").protocol_lower(), "socks");
        assert!(outbound("FREEDOM").protocol_is("freedom"));
        assert_eq!(outbound("Freedom").protocol_lower(), "freedom");
        // 原文不动，保证 dump 回显
        assert_eq!(outbound("FREEDOM").protocol, "FREEDOM");
    }
}
