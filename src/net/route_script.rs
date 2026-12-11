//! `routing.script` 的 Lua 数据面。
//!
//! 官方（26.11.9，`app/router/script.go` + `app/router/lua.go`）的语义：
//! - 配了 `routing.script` 就**完全**不跑 `rules`，每次选路直接交给脚本
//!   （`Router.PickRoute` 里 `if r.script != nil` 优先）；
//! - 入参 11 个：`ctx, inboundTag, sourcePort, targetPort, localPort,
//!   targetDomain, network, protocol, user, vlessRoute, skipDNSResolve`；
//! - 返回 `(outboundTag, ruleTag, err)`；`outboundTag` 为空视作「没有可用路由」，
//!   `err` 非空则本次选路失败；
//! - 启动打 `app/router: routing script initialized`；脚本缺 `HandleRoute`
//!   时启动失败：`failed to initialize routing script > routing script must define HandleRoute(...)`；
//! - 脚本里可 `require("xray.router")` 拿网络常量、`PickOutbound(tag)` 走 balancer、
//!   `FindProcess()` 查本地连接归属进程，上下文对象另有
//!   `GetSourceIPs/GetTargetIPs/GetLocalIPs/GetAttributes`。

use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use mlua::{Lua, MetaMethod, Table, UserData, UserDataMethods, Value};

use crate::route::Router;

/// 官方 `scriptExecutionTimeout`（routing 与 dns 共用 6s）。
pub const SCRIPT_TIMEOUT: Duration = Duration::from_secs(6);

/// 给状态装一个「每 1 万条指令检查一次」的超时钩子。
pub fn install_timeout(lua: &Lua, started: Instant, message: &str) {
    let message = message.to_string();
    let _ = lua.set_hook(
        mlua::HookTriggers::new().every_nth_instruction(10_000),
        move |_, _| {
            if started.elapsed() > SCRIPT_TIMEOUT {
                return Err(mlua::Error::runtime(message.clone()));
            }
            Ok(mlua::VmState::Continue)
        },
    );
}

/// 传给 `HandleRoute` 的上下文快照（官方 `routing.Context`）。
#[derive(Clone, Debug, Default)]
pub struct RouteCtx {
    pub inbound_tag: String,
    pub source_port: u16,
    pub target_port: u16,
    pub local_port: u16,
    /// 官方传的是已小写化的目标域名；目标是 IP 时为空串。
    pub target_domain: String,
    /// 官方 `net.Network`：2 = TCP，3 = UDP。
    pub network: i32,
    pub protocol: String,
    pub user: String,
    pub vless_route: i64,
    pub skip_dns_resolve: bool,
    pub source_ips: Vec<IpAddr>,
    pub target_ips: Vec<IpAddr>,
    pub local_ips: Vec<IpAddr>,
    pub attributes: Vec<(String, String)>,
}

impl RouteCtx {
    /// `network` 字符串（`"tcp"` / `"udp"`）转官方枚举值。
    pub fn network_from_str(network: &str) -> i32 {
        match network {
            "tcp" => 2,
            "udp" => 3,
            "unix" => 4,
            _ => 0,
        }
    }
}

/// `GetAttributes()` 的返回：官方是只读 map userdata，脚本里 `attrs["key"]`
/// 取值，取不到回 nil（不能用 Lua table，`type()` 结果就不同了）。
pub(crate) struct LuaAttributes(pub Vec<(String, String)>);

impl UserData for LuaAttributes {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |_, this, key: String| {
            Ok(this
                .0
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&key))
                .map(|(_, v)| v.clone()))
        });
        methods.add_method("Len", |_, this, ()| Ok(this.0.len()));
    }
}

/// 脚本里拿到的上下文对象。
pub(crate) struct LuaRouteCtx(pub RouteCtx);

impl UserData for LuaRouteCtx {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("GetSourceIPs", |_, this, ()| {
            Ok(crate::dns_script::LuaIps(this.0.source_ips.clone()))
        });
        methods.add_method("GetTargetIPs", |_, this, ()| {
            Ok(crate::dns_script::LuaIps(this.0.target_ips.clone()))
        });
        methods.add_method("GetLocalIPs", |_, this, ()| {
            Ok(crate::dns_script::LuaIps(this.0.local_ips.clone()))
        });
        methods.add_method("GetAttributes", |_, this, ()| {
            Ok(LuaAttributes(this.0.attributes.clone()))
        });
    }
}

/// 已编译的 routing 脚本。
pub struct RouteScript {
    source: String,
    name: String,
    /// 复用单状态、串行执行（官方是状态池，语义等价）。
    lua: Mutex<Option<Lua>>,
    /// `PickOutbound` 需要回查 balancer；Router 建好后再回填。
    router: Arc<Mutex<Weak<Router>>>,
    announced: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for RouteScript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteScript")
            .field("name", &self.name)
            .finish()
    }
}

impl RouteScript {
    /// 只做语法编译（官方 `newScriptEngine` 的 `xlua.Compile`）。
    pub fn new(source: String, name: String) -> Result<Self, String> {
        {
            let lua = crate::dns_script::build_state(&name)?;
            lua.load(&source)
                .set_name(name.clone())
                .into_function()
                .map_err(|e| format!("{e}"))?;
        }
        Ok(RouteScript {
            source,
            name,
            lua: Mutex::new(None),
            router: Arc::new(Mutex::new(Weak::new())),
            announced: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn matches(&self, source: &str) -> bool {
        self.source == source
    }

    /// 记录所属 Router（`PickOutbound` 用）。
    pub fn bind_router(&self, router: &Arc<Router>) {
        if let Ok(mut g) = self.router.lock() {
            *g = Arc::downgrade(router);
        }
    }

    /// 执行脚本顶层并校验 `HandleRoute`（官方 `script.start`）。
    pub fn init(&self) -> Result<(), String> {
        let mut guard = match self.lua.lock() {
            Ok(l) => l,
            Err(p) => p.into_inner(),
        };
        if guard.is_some() {
            return Ok(());
        }
        let lua = self.build_program()?;
        *guard = Some(lua);
        Ok(())
    }

    fn build_program(&self) -> Result<Lua, String> {
        let lua = crate::dns_script::build_state(&self.name)?;
        register_modules(&lua, self.router.clone()).map_err(|e| format!("{e}"))?;
        lua.load(&self.source)
            .set_name(self.name.clone())
            .exec()
            .map_err(|e| format!("{e}"))?;
        let has = lua
            .globals()
            .get::<Option<mlua::Function>>("HandleRoute")
            .map_err(|e| format!("{e}"))?;
        if has.is_none() {
            return Err("routing script must define HandleRoute(...)".to_string());
        }
        Ok(lua)
    }

    /// 调一次 `HandleRoute`，返回 `(outboundTag, ruleTag)`；`Err` 是脚本报错。
    pub fn route(&self, ctx: &RouteCtx) -> Result<(Option<String>, Option<String>), String> {
        let mut guard = match self.lua.lock() {
            Ok(l) => l,
            Err(p) => p.into_inner(),
        };
        if guard.is_none() {
            *guard = Some(self.build_program()?);
        }
        if !self
            .announced
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            crate::app::log::log_line(
                crate::app::log::LogLevel::Info,
                "app/router: routing script initialized",
            );
        }
        let lua = guard.as_ref().expect("state initialized above");
        let started = Instant::now();
        install_timeout(lua, started, "routing script execution timed out");

        let run = || -> Result<(Option<String>, Option<String>), mlua::Error> {
            let f: mlua::Function = lua.globals().get("HandleRoute")?;
            let userdata = lua.create_userdata(LuaRouteCtx(ctx.clone()))?;
            let (outbound, rule, err): (Value, Value, Value) = f.call((
                userdata,
                ctx.inbound_tag.clone(),
                ctx.source_port as i64,
                ctx.target_port as i64,
                ctx.local_port as i64,
                ctx.target_domain.clone(),
                ctx.network,
                ctx.protocol.clone(),
                ctx.user.clone(),
                ctx.vless_route,
                ctx.skip_dns_resolve,
            ))?;
            if !matches!(err, Value::Nil) {
                return Err(mlua::Error::runtime(format!(
                    "routing script error must be an error or string: {}",
                    crate::dns_script::lua_value_string(&err)
                )));
            }
            let outbound = match outbound {
                Value::Nil => None,
                Value::String(s) => {
                    let s = s.to_string_lossy().to_string();
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                }
                _ => {
                    return Err(mlua::Error::runtime(
                        "routing script outboundTag must be a string or nil",
                    ))
                }
            };
            let rule = match rule {
                Value::Nil => None,
                Value::String(s) => Some(s.to_string_lossy().to_string()),
                _ => {
                    return Err(mlua::Error::runtime(
                        "routing script ruleTag must be a string",
                    ))
                }
            };
            Ok((outbound, rule))
        };
        let out = run().map_err(|e| format!("{e}"));
        crate::dns_script::clear_timeout(lua);
        out
    }
}

/// 官方 `findProcess`：先做本机/网络校验，再落到平台实现。
fn find_process_for(
    lua: &Lua,
    ctx: &RouteCtx,
) -> Result<(i32, String, String, Value), mlua::Error> {
    let nil = |lua: &Lua, s: &str| -> mlua::Result<Value> {
        if s.is_empty() {
            Ok(Value::Nil)
        } else {
            Ok(Value::String(lua.create_string(s)?))
        }
    };
    let Some(src) = ctx.source_ips.first() else {
        return Ok((
            0,
            String::new(),
            String::new(),
            nil(lua, "process lookup requires a source IP")?,
        ));
    };
    let network = match ctx.network {
        2 => "tcp",
        3 => "udp",
        _ => {
            return Ok((
                0,
                String::new(),
                String::new(),
                nil(lua, "process lookup requires TCP or UDP")?,
            ))
        }
    };
    let (target_ip, target_port) = match ctx.target_ips.first() {
        Some(ip) => (ip.to_string(), ctx.target_port),
        None => (String::new(), 0),
    };
    match crate::find_process::find_process(
        network,
        &src.to_string(),
        ctx.source_port,
        &target_ip,
        target_port,
    ) {
        Ok((pid, name, path)) => Ok((pid, name, path, Value::Nil)),
        Err(e) => Ok((0, String::new(), String::new(), nil(lua, &e)?)),
    }
}

/// `xray.router`：网络常量、`LocalOS`、`PickOutbound`、`FindProcess`。
fn register_modules(lua: &Lua, router: Arc<Mutex<Weak<Router>>>) -> Result<(), mlua::Error> {
    crate::dns_script::register_common(lua)?;
    let preload: Table = lua
        .globals()
        .get::<Table>("package")?
        .get::<Table>("preload")?;

    preload.set(
        "xray.router",
        lua.create_function(move |lua, ()| {
            let module = lua.create_table()?;
            module.set("NetworkUnknown", 0)?;
            module.set("NetworkTCP", 2)?;
            module.set("NetworkUDP", 3)?;
            module.set("NetworkUNIX", 4)?;
            // 官方是 `runtime.GOOS`：darwin / linux / windows。
            module.set(
                "LocalOS",
                match std::env::consts::OS {
                    "macos" => "darwin",
                    os => os,
                },
            )?;
            let bound = router.clone();
            module.set(
                "PickOutbound",
                lua.create_function(move |lua, tag: String| {
                    let router = bound.lock().ok().and_then(|g| g.upgrade());
                    let Some(router) = router else {
                        return Ok((
                            Value::Nil,
                            Value::String(lua.create_string("router is not initialized")?),
                        ));
                    };
                    match router.pick_balancer(&tag) {
                        Ok(tag) => Ok((Value::String(lua.create_string(tag)?), Value::Nil)),
                        Err(e) => Ok((Value::Nil, Value::String(lua.create_string(e)?))),
                    }
                })?,
            )?;
            // 官方是 `xray.router.FindProcess(ctx)`：第一个参数必须是上下文对象。
            module.set(
                "FindProcess",
                lua.create_function(move |lua, ctx: Option<mlua::AnyUserData>| {
                    let Some(ud) = ctx else {
                        return Err(mlua::Error::runtime(
                            "bad argument #1 to 'FindProcess' (routing context expected)",
                        ));
                    };
                    let c = ud.borrow::<LuaRouteCtx>()?;
                    let (pid, name, path, err) = find_process_for(lua, &c.0)?;
                    Ok((
                        pid,
                        Value::String(lua.create_string(name)?),
                        Value::String(lua.create_string(path)?),
                        err,
                    ))
                })?,
            )?;
            Ok(module)
        })?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, Weak};

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("合法 IP")
    }

    fn minimal_ctx() -> RouteCtx {
        RouteCtx {
            inbound_tag: "in".to_string(),
            source_port: 12345,
            target_port: 443,
            local_port: 8080,
            target_domain: "example.com".to_string(),
            network: 2,
            protocol: "tcp".to_string(),
            user: "u".to_string(),
            vless_route: 0,
            skip_dns_resolve: false,
            source_ips: vec![ip("1.1.1.1")],
            target_ips: vec![ip("8.8.8.8")],
            local_ips: vec![ip("127.0.0.1")],
            attributes: vec![("k".to_string(), "v".to_string())],
        }
    }

    #[test]
    fn network_from_str_mapping() {
        assert_eq!(RouteCtx::network_from_str("tcp"), 2);
        assert_eq!(RouteCtx::network_from_str("udp"), 3);
        assert_eq!(RouteCtx::network_from_str("unix"), 4);
        assert_eq!(RouteCtx::network_from_str(""), 0);
        assert_eq!(RouteCtx::network_from_str("icmp"), 0);
    }

    #[test]
    fn lua_attributes_case_insensitive_index_and_missing() -> mlua::Result<()> {
        let lua = Lua::new();
        let ud = lua.create_userdata(LuaAttributes(vec![("Key".to_string(), "v".to_string())]))?;
        lua.globals().set("attrs", ud)?;
        assert_eq!(lua.load("return attrs['key']").eval::<String>()?, "v");
        assert_eq!(lua.load("return attrs['KEY']").eval::<String>()?, "v");
        let missing: Option<String> = lua.load("return attrs['nope']").eval()?;
        assert!(missing.is_none());
        Ok(())
    }

    #[test]
    fn lua_attributes_len() -> mlua::Result<()> {
        let lua = Lua::new();
        let ud = lua.create_userdata(LuaAttributes(vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ]))?;
        lua.globals().set("attrs", ud)?;
        assert_eq!(lua.load("return attrs:Len()").eval::<i64>()?, 2);
        Ok(())
    }

    #[test]
    fn lua_route_ctx_ip_lists_and_attributes() -> mlua::Result<()> {
        let lua = Lua::new();
        let ud = lua.create_userdata(LuaRouteCtx(minimal_ctx()))?;
        lua.globals().set("ctx", ud)?;
        assert_eq!(
            lua.load("return ctx:GetSourceIPs():String()")
                .eval::<String>()?,
            "1.1.1.1"
        );
        assert_eq!(
            lua.load("return ctx:GetTargetIPs():String()")
                .eval::<String>()?,
            "8.8.8.8"
        );
        assert_eq!(
            lua.load("return ctx:GetLocalIPs():String()")
                .eval::<String>()?,
            "127.0.0.1"
        );
        assert_eq!(
            lua.load("return ctx:GetAttributes()['k']")
                .eval::<String>()?,
            "v"
        );
        Ok(())
    }

    #[test]
    fn route_script_new_valid_name_and_matches() {
        let s =
            RouteScript::new("function HandleRoute() end".to_string(), "r".to_string()).unwrap();
        assert_eq!(s.name(), "r");
        assert!(s.matches("function HandleRoute() end"));
        assert!(!s.matches("other"));
    }

    #[test]
    fn route_script_new_syntax_error() {
        assert!(RouteScript::new("function broken(".to_string(), "bad".to_string()).is_err());
    }

    #[test]
    fn route_script_init_requires_handle_route() {
        let s = RouteScript::new("return 1".to_string(), "no-handler".to_string()).unwrap();
        let err = s.init().unwrap_err();
        assert!(err.contains("HandleRoute"), "实际错误: {err}");
    }

    #[test]
    fn route_script_init_ok_and_idempotent() {
        let s = RouteScript::new(
            "function HandleRoute() return nil, nil, nil end".to_string(),
            "ok".to_string(),
        )
        .unwrap();
        s.init().unwrap();
        s.init().unwrap(); // 已初始化，直接返回 Ok
    }

    #[test]
    fn route_returns_outbound_and_rule() {
        let s = RouteScript::new(
            "function HandleRoute() return 'out-tag', 'rule-tag', nil end".to_string(),
            "r".to_string(),
        )
        .unwrap();
        let (out, rule) = s.route(&minimal_ctx()).unwrap();
        assert_eq!(out.as_deref(), Some("out-tag"));
        assert_eq!(rule.as_deref(), Some("rule-tag"));
    }

    #[test]
    fn route_empty_outbound_becomes_none() {
        let s = RouteScript::new(
            "function HandleRoute() return '', 'rule', nil end".to_string(),
            "r".to_string(),
        )
        .unwrap();
        let (out, rule) = s.route(&minimal_ctx()).unwrap();
        assert_eq!(out, None);
        assert_eq!(rule.as_deref(), Some("rule"));
    }

    #[test]
    fn route_nil_rule_becomes_none() {
        let s = RouteScript::new(
            "function HandleRoute() return 'out', nil, nil end".to_string(),
            "r".to_string(),
        )
        .unwrap();
        let (out, rule) = s.route(&minimal_ctx()).unwrap();
        assert_eq!(out.as_deref(), Some("out"));
        assert_eq!(rule, None);
    }

    #[test]
    fn route_script_error_returns_err() {
        let s = RouteScript::new(
            "function HandleRoute() return nil, nil, 'boom' end".to_string(),
            "r".to_string(),
        )
        .unwrap();
        let err = s.route(&minimal_ctx()).unwrap_err();
        assert!(err.contains("boom"), "实际错误: {err}");
    }

    #[test]
    fn route_non_string_outbound_errors() {
        let s = RouteScript::new(
            "function HandleRoute() return 123, 'r', nil end".to_string(),
            "r".to_string(),
        )
        .unwrap();
        let err = s.route(&minimal_ctx()).unwrap_err();
        assert!(
            err.contains("outboundTag must be a string"),
            "实际错误: {err}"
        );
    }

    #[test]
    fn route_non_string_rule_errors() {
        let s = RouteScript::new(
            "function HandleRoute() return 'o', 456, nil end".to_string(),
            "r".to_string(),
        )
        .unwrap();
        let err = s.route(&minimal_ctx()).unwrap_err();
        assert!(err.contains("ruleTag must be a string"), "实际错误: {err}");
    }

    #[test]
    fn register_modules_constants_and_uninitialized_pickoutbound() -> mlua::Result<()> {
        let lua = Lua::new();
        let router: Arc<Mutex<Weak<Router>>> = Arc::new(Mutex::new(Weak::new()));
        register_modules(&lua, router)?;
        lua.load(
            r#"
            local m = require("xray.router")
            assert(m.NetworkUnknown == 0)
            assert(m.NetworkTCP == 2)
            assert(m.NetworkUDP == 3)
            assert(m.NetworkUNIX == 4)
            assert(m.LocalOS == "linux")
            local o, e = m.PickOutbound("x")
            assert(o == nil)
            assert(e == "router is not initialized")
            "#,
        )
        .exec()?;
        Ok(())
    }

    #[test]
    fn register_modules_findprocess_requires_ctx() -> mlua::Result<()> {
        let lua = Lua::new();
        let router: Arc<Mutex<Weak<Router>>> = Arc::new(Mutex::new(Weak::new()));
        register_modules(&lua, router)?;
        let ok: bool = lua
            .load(
                r#"
                local m = require("xray.router")
                local ok, err = pcall(function() return m.FindProcess() end)
                return (not ok) and tostring(err):find("routing context expected") ~= nil
                "#,
            )
            .eval()?;
        assert!(ok, "缺 ctx 时应报错且信息含 routing context expected");
        Ok(())
    }
}
