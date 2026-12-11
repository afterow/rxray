//! `dns.script` 的 Lua 数据面。
//!
//! 官方（26.11.9）用 gopher-lua 起一个「程序 + 状态池」，每个查询在独立的
//! `LState` 里跑 `HandleDNSQuery(domain, ipv4, ipv6, fake)`，脚本通过
//! `require("xray.dns")` 拿到配置里的 servers 自行转发。这里用 mlua 复刻同样的
//! 形状：脚本顶层只执行一次，之后每次查询只调用 `HandleDNSQuery`。
//!
//! 与官方一致的几处语义：
//! - `dns.hosts` 命中优先，脚本**不**参与（官方 `DNS.LookupIP` 先查 hosts）；
//! - 配了脚本就不再走 `servers` 的默认串行/并行解析；
//! - `Server:Query` 的第三个参数（fake）为真时，FakeDNS 服务器返回空应答；
//! - 脚本返回值是 `(ips, ttl, err)`，ips 为空时按「空应答」处理。

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlua::{Lua, Table, UserData, UserDataMethods, Value};

/// 官方 `scriptExecutionTimeout`。
pub const SCRIPT_TIMEOUT: Duration = Duration::from_secs(6);

/// 脚本里 `Server:Query` 返回的地址列表（官方是 `[]net.IP` 的 userdata）。
#[derive(Clone, Debug)]
pub struct LuaIps(pub Vec<IpAddr>);

/// 单个地址（官方是 luar 包装的 `net.IP`，脚本里用 `:String()` / `:Equal()`）。
#[derive(Clone, Debug)]
pub struct LuaIp(pub IpAddr);

impl UserData for LuaIp {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("String", |_, this, ()| Ok(this.0.to_string()));
        methods.add_method("Equal", |_, this, other: Value| match other {
            Value::UserData(ud) => match ud.borrow::<LuaIp>() {
                Ok(o) => Ok(this.0 == o.0),
                Err(_) => Ok(false),
            },
            _ => Ok(false),
        });
        methods.add_method("IsIPv4", |_, this, ()| Ok(this.0.is_ipv4()));
        methods.add_method("IsIPv6", |_, this, ()| Ok(this.0.is_ipv6()));
    }
}

impl UserData for LuaIps {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Len", |_, this, ()| Ok(this.0.len()));
        methods.add_method("String", |_, this, ()| {
            Ok(this
                .0
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(","))
        });
        // 官方是 luar 包装的 Go slice：脚本里 `#ips` 取长度、`ips[1]` 取元素。
        methods.add_meta_method(mlua::MetaMethod::Len, |_, this, ()| Ok(this.0.len()));
        methods.add_meta_method(mlua::MetaMethod::Index, |_, this, idx: i64| {
            let i = idx - 1;
            if i < 0 || i as usize >= this.0.len() {
                return Ok(None);
            }
            Ok(Some(LuaIp(this.0[i as usize])))
        });
    }
}

/// 一次脚本查询的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptResult {
    Ips(Vec<IpAddr>, u32),
    Empty,
    Error(String),
}

/// 单台服务器的查询能力；由 `Resolver` 在调用脚本时注入，避免脚本反过来持有 Resolver。
pub trait ServerQuery: Send + Sync {
    /// `id` 为配置里的 server tag（官方 `client.id`，没有 tag 时是 `addr`）。
    fn servers(&self) -> Vec<String>;
    /// 同步查询第 `idx` 台服务器；返回 `(ips, ttl, err)`。`fake` 为真且该服务器是
    /// FakeDNS 时返回空应答（官方 `ErrEmptyResponse`）。
    fn query(
        &self,
        idx: usize,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> (Vec<IpAddr>, u32, Option<String>);
}

/// 已编译的 DNS 脚本。
pub struct DnsScript {
    /// 脚本源码与 chunk 名（用于 `xray.log` 的前缀与报错定位）。
    source: String,
    name: String,
    /// 复用的 Lua 状态：官方是状态池，这里单状态 + 互斥，等价于「串行执行脚本」。
    /// 首次查询时才建状态并执行脚本顶层——脚本顶层常用 `require("xray.dns")`，
    /// 必须等 servers 就绪（官方是在 `DNS.Start` 里建池的）。
    lua: Mutex<Option<Lua>>,
    /// 首次 `init` 注入的服务器查询器，后续查询复用（官方状态池也只注册一次模块）。
    servers: Mutex<Option<Arc<dyn ServerQuery>>>,
    /// 官方 `DNS.Start` 那条 `app/dns: DNS script initialized` 只打一次。
    announced: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for DnsScript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsScript")
            .field("name", &self.name)
            .finish()
    }
}

impl DnsScript {
    /// 编译并执行脚本顶层（官方 `newScriptEngine` + `Program.NewState`）。
    pub fn new(source: String, name: String) -> Result<Self, String> {
        // 建一个临时状态只做语法检查（官方 `Compile` 阶段只编译不执行）。
        {
            let lua = build_state(&name)?;
            lua.load(&source)
                .set_name(name.clone())
                .into_function()
                .map_err(|e| format!("{e}"))?;
        }
        Ok(DnsScript {
            source,
            name,
            lua: Mutex::new(None),
            servers: Mutex::new(None),
            announced: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// 脚本是否与给定源码一致（配置热加载时用来判断能否复用）。
    pub fn matches(&self, source: &str) -> bool {
        self.source == source
    }

    /// 保存服务器查询器并**立即**执行脚本顶层、校验 `HandleDNSQuery`
    /// （官方 `DNS.Start` → `script.start`；缺函数按启动失败处理）。
    pub fn init(&self, servers: Arc<dyn ServerQuery>) -> Result<(), String> {
        if let Ok(mut g) = self.servers.lock() {
            *g = Some(servers.clone());
        }
        let mut guard = match self.lua.lock() {
            Ok(l) => l,
            Err(p) => p.into_inner(),
        };
        if guard.is_some() {
            return Ok(());
        }
        let lua = self.build_program(servers)?;
        *guard = Some(lua);
        Ok(())
    }

    /// 当前注册的服务器查询器（`init` 之前为空）。
    pub fn servers(&self) -> Option<Arc<dyn ServerQuery>> {
        self.servers.lock().ok().and_then(|g| g.clone())
    }

    fn build_program(&self, servers: Arc<dyn ServerQuery>) -> Result<Lua, String> {
        let lua = build_state(&self.name)?;
        register_modules(&lua, servers).map_err(|e| format!("{e}"))?;
        lua.load(&self.source)
            .set_name(self.name.clone())
            .exec()
            .map_err(|e| format!("{e}"))?;
        let has = lua
            .globals()
            .get::<Option<mlua::Function>>("HandleDNSQuery")
            .map_err(|e| format!("{e}"))?;
        if has.is_none() {
            return Err("DNS script must define HandleDNSQuery(...)".to_string());
        }
        Ok(lua)
    }

    /// 调一次 `HandleDNSQuery`。`servers` 为本次查询可用的服务器查询器。
    pub fn query(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
        servers: Arc<dyn ServerQuery>,
    ) -> ScriptResult {
        let mut guard = match self.lua.lock() {
            Ok(l) => l,
            Err(p) => p.into_inner(),
        };
        if guard.is_none() {
            match self.build_program(servers.clone()) {
                Ok(lua) => *guard = Some(lua),
                Err(e) => return ScriptResult::Error(e),
            }
        }
        if !self
            .announced
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            crate::app::log::log_line(
                crate::app::log::LogLevel::Info,
                "app/dns: DNS script initialized",
            );
        }
        let lua = guard.as_ref().expect("state initialized above");
        let started = Instant::now();
        install_timeout(lua, started);
        let run = || -> Result<ScriptResult, mlua::Error> {
            register_modules(lua, servers)?;
            let f: mlua::Function = lua.globals().get("HandleDNSQuery")?;
            let (ips, ttl, err): (Value, Option<u32>, Option<Value>) =
                f.call((domain.to_ascii_lowercase(), ipv4, ipv6, fake))?;
            if let Some(err) = err {
                return Ok(ScriptResult::Error(lua_value_string(&err)));
            }
            // 官方只接受 `xray.dns.Servers[i]:Query` 返回的 userdata 切片；手写字符串表会报
            // `common/lua: DNS script IPs must be native IP slice userdata`。
            // 官方 `nil` → `ErrEmptyResponse`（空应答），其它非 userdata 才是类型错误。
            if matches!(ips, Value::Nil) {
                return Ok(ScriptResult::Empty);
            }
            let list = match &ips {
                Value::UserData(ud) => match ud.borrow::<LuaIps>() {
                    Ok(l) => l.0.clone(),
                    Err(_) => {
                        return Ok(ScriptResult::Error(
                            "common/lua: DNS script IPs must be native IP slice userdata"
                                .to_string(),
                        ))
                    }
                },
                _ => {
                    return Ok(ScriptResult::Error(
                        "common/lua: DNS script IPs must be native IP slice userdata".to_string(),
                    ))
                }
            };
            let ttl = ttl.unwrap_or(0);
            if list.is_empty() {
                return Ok(ScriptResult::Empty);
            }
            let want_v4 = ipv4;
            let list: Vec<IpAddr> = list
                .into_iter()
                .filter(|ip| !ipv4 || ip.is_ipv4())
                .filter(|ip| !ipv6 || ipv4 || ip.is_ipv6())
                .collect();
            let _ = want_v4;
            if list.is_empty() {
                return Ok(ScriptResult::Empty);
            }
            Ok(ScriptResult::Ips(list, ttl))
        };
        let out = match run() {
            Ok(v) => v,
            Err(e) => ScriptResult::Error(format!("{e}")),
        };
        clear_timeout(lua);
        out
    }
}

pub(crate) fn lua_value_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.to_string_lossy().to_string(),
        other => format!("{other:?}"),
    }
}

/// 建一个与官方 `newSandboxedState` 对齐的状态：只开 base/table/string/math/os，
/// 去掉能读写文件、跳出沙箱的全局函数。
pub(crate) fn build_state(name: &str) -> Result<Lua, String> {
    let libs = mlua::StdLib::TABLE
        | mlua::StdLib::STRING
        | mlua::StdLib::MATH
        | mlua::StdLib::OS
        | mlua::StdLib::PACKAGE;
    let lua = Lua::new_with(libs, mlua::LuaOptions::new()).map_err(|e| format!("{e}"))?;
    let g = lua.globals();
    for dead in [
        "dofile",
        "loadfile",
        "load",
        "loadstring",
        "getfenv",
        "setfenv",
        "collectgarbage",
        "module",
    ] {
        g.set(dead, Value::Nil).map_err(|e| format!("{e}"))?;
    }
    let _ = name;
    Ok(lua)
}

/// `xray.log` 与 `xray.geodata`：dns / routing 两种脚本都用同一份实现
/// （官方 `log.RegisterLua`、`geodata.RegisterLua` 各自独立注册）。
pub(crate) fn register_common(lua: &Lua) -> Result<(), mlua::Error> {
    let preload: Table = lua
        .globals()
        .get::<Table>("package")?
        .get::<Table>("preload")?;

    preload.set(
        "xray.geodata",
        lua.create_function(|lua, ()| {
            let module = lua.create_table()?;
            module.set(
                "BuildDomainMatcher",
                lua.create_function(|lua, rules: mlua::Variadic<String>| {
                    let list: Vec<String> = rules.into_iter().collect();
                    lua.create_userdata(crate::lua_geodata::LuaDomainMatcher::new(&list))
                })?,
            )?;
            module.set(
                "BuildIPMatcher",
                lua.create_function(|lua, rules: mlua::Variadic<String>| {
                    let list: Vec<String> = rules.into_iter().collect();
                    lua.create_userdata(crate::lua_geodata::LuaIpMatcher::new(&list))
                })?,
            )?;
            Ok(module)
        })?,
    )?;

    preload.set(
        "xray.log",
        lua.create_function(|lua, ()| {
            let module = lua.create_table()?;
            for (name, level) in [
                ("Debug", crate::app::log::LogLevel::Debug),
                ("Info", crate::app::log::LogLevel::Info),
                ("Warning", crate::app::log::LogLevel::Warning),
                ("Error", crate::app::log::LogLevel::Error),
            ] {
                module.set(
                    name,
                    lua.create_function(move |_lua, args: mlua::Variadic<Value>| {
                        let mut text = String::new();
                        for v in args {
                            match v {
                                Value::String(s) => text.push_str(&s.to_string_lossy()),
                                other => text.push_str(&lua_value_string(&other)),
                            }
                        }
                        crate::app::log::log_line(level, &text);
                        Ok(())
                    })?,
                )?;
            }
            Ok(module)
        })?,
    )?;
    Ok(())
}

/// 注册 `xray.dns` 与 `xray.log`（官方 `geodata.RegisterLua` / `log.RegisterLua` /
/// `DNS.registerLua`，本轮先做 dns 与 log）。
fn register_modules(lua: &Lua, servers: Arc<dyn ServerQuery>) -> Result<(), mlua::Error> {
    register_common(lua)?;
    let preload: Table = lua
        .globals()
        .get::<Table>("package")?
        .get::<Table>("preload")?;

    let ids = servers.servers();
    preload.set(
        "xray.dns",
        lua.create_function(move |lua, ()| {
            let list = lua.create_table()?;
            for (idx, id) in ids.iter().enumerate() {
                let srv = lua.create_table()?;
                srv.set("ID", id.clone())?;
                let servers = servers.clone();
                srv.set(
                    "Query",
                    lua.create_function(
                        move |lua,
                              (_, domain, ipv4, ipv6, fake): (
                            Value,
                            String,
                            Option<bool>,
                            Option<bool>,
                            Option<bool>,
                        )| {
                            let (ips, ttl, err) = servers.query(
                                idx,
                                &domain,
                                ipv4.unwrap_or(true),
                                ipv6.unwrap_or(true),
                                fake.unwrap_or(false),
                            );
                            let err: Value = match err {
                                Some(e) => Value::String(lua.create_string(e)?),
                                None => Value::Nil,
                            };
                            Ok((LuaIps(ips), ttl, err))
                        },
                    )?,
                )?;
                list.set(idx + 1, srv)?;
            }
            let module = lua.create_table()?;
            module.set("Servers", list)?;
            Ok(module)
        })?,
    )?;

    Ok(())
}

/// 官方 `luar` 的指令计数 + 6s 超时钩子：脚本跑飞时中止，避免拖住整个解析。
fn install_timeout(lua: &Lua, started: Instant) {
    crate::route_script::install_timeout(lua, started, "DNS script execution timed out");
}

pub(crate) fn clear_timeout(lua: &Lua) {
    lua.remove_hook();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("合法 IP")
    }

    #[test]
    fn dns_script_new_valid_name_and_matches() {
        let s = DnsScript::new("return 1".to_string(), "dns-test".to_string()).unwrap();
        assert_eq!(s.name(), "dns-test");
        assert!(s.matches("return 1"));
        assert!(!s.matches("return 2"));
    }

    #[test]
    fn dns_script_new_syntax_error_is_err() {
        assert!(DnsScript::new("function broken(".to_string(), "bad".to_string()).is_err());
    }

    #[test]
    fn lua_value_string_passthrough_string() {
        let lua = Lua::new();
        let v = Value::String(lua.create_string("hello").unwrap());
        assert_eq!(lua_value_string(&v), "hello");
    }

    #[test]
    fn lua_value_string_non_string_uses_debug() {
        assert!(lua_value_string(&Value::Integer(42)).contains("42"));
        assert!(lua_value_string(&Value::Boolean(true)).contains("true"));
        assert!(lua_value_string(&Value::Nil).contains("Nil"));
    }

    #[test]
    fn build_state_strips_dangerous_globals() {
        let lua = build_state("sandbox-test").unwrap();
        for dead in [
            "dofile",
            "loadfile",
            "load",
            "loadstring",
            "getfenv",
            "setfenv",
            "collectgarbage",
            "module",
        ] {
            let v = lua.globals().get::<Value>(dead).unwrap();
            assert!(matches!(v, Value::Nil), "{dead} 应被置为 nil");
        }
    }

    #[test]
    fn build_state_keeps_string_and_math() {
        let lua = build_state("sandbox-test").unwrap();
        let upper: String = lua.load("return string.upper('abc')").eval().unwrap();
        assert_eq!(upper, "ABC");
        let floor: f64 = lua.load("return math.floor(3.7)").eval().unwrap();
        assert_eq!(floor, 3.0);
    }

    #[test]
    fn lua_ip_string_and_family() -> mlua::Result<()> {
        let lua = Lua::new();
        let v4 = lua.create_userdata(LuaIp(ip("127.0.0.1")))?;
        lua.globals().set("v4", v4)?;
        let s: String = lua.load("return v4:String()").eval()?;
        assert_eq!(s, "127.0.0.1");
        assert!(lua.load("return v4:IsIPv4()").eval::<bool>()?);
        assert!(!lua.load("return v4:IsIPv6()").eval::<bool>()?);

        let v6 = lua.create_userdata(LuaIp(ip("::1")))?;
        lua.globals().set("v6", v6)?;
        assert!(lua.load("return v6:IsIPv6()").eval::<bool>()?);
        assert!(!lua.load("return v6:IsIPv4()").eval::<bool>()?);
        let s6: String = lua.load("return v6:String()").eval()?;
        assert_eq!(s6, "::1");
        Ok(())
    }

    #[test]
    fn lua_ip_equal() -> mlua::Result<()> {
        let lua = Lua::new();
        let a = lua.create_userdata(LuaIp(ip("1.2.3.4")))?;
        let b = lua.create_userdata(LuaIp(ip("1.2.3.4")))?;
        let c = lua.create_userdata(LuaIp(ip("5.6.7.8")))?;
        lua.globals().set("a", a)?;
        lua.globals().set("b", b)?;
        lua.globals().set("c", c)?;
        assert!(lua.load("return a:Equal(b)").eval::<bool>()?);
        assert!(!lua.load("return a:Equal(c)").eval::<bool>()?);
        // 非 userdata 参数（字符串）返回 false，不报错。
        assert!(!lua.load("return a:Equal('1.2.3.4')").eval::<bool>()?);
        Ok(())
    }

    #[test]
    fn lua_ips_len_string_and_one_based_index() -> mlua::Result<()> {
        let lua = Lua::new();
        let ips = LuaIps(vec![ip("1.1.1.1"), ip("8.8.8.8")]);
        let ud = lua.create_userdata(ips)?;
        lua.globals().set("ips", ud)?;

        assert_eq!(lua.load("return ips:Len()").eval::<i64>()?, 2);
        assert_eq!(lua.load("return #ips").eval::<i64>()?, 2); // MetaMethod::Len
        let joined: String = lua.load("return ips:String()").eval()?;
        assert_eq!(joined, "1.1.1.1,8.8.8.8");

        let first: String = lua.load("return ips[1]:String()").eval()?;
        assert_eq!(first, "1.1.1.1");
        let second: String = lua.load("return ips[2]:String()").eval()?;
        assert_eq!(second, "8.8.8.8");
        Ok(())
    }

    #[test]
    fn lua_ips_index_out_of_range_and_zero_are_nil() -> mlua::Result<()> {
        let lua = Lua::new();
        let ips = LuaIps(vec![ip("1.1.1.1")]);
        let ud = lua.create_userdata(ips)?;
        lua.globals().set("ips", ud)?;

        let beyond: Option<Value> = lua.load("return ips[3]").eval()?;
        assert!(beyond.is_none());
        let zero: Option<Value> = lua.load("return ips[0]").eval()?;
        assert!(zero.is_none());
        Ok(())
    }
}
