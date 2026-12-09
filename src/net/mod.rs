//! 网络支撑：路由、DNS、geo 数据、套接字选项与嗅探。

// 本组按官方实现保留完整表面（常量、构造器、setter、未接线分支），
// 运行期不一定全部从启动路径可达，故在此组级放行 `dead_code`。
#![allow(dead_code)]

pub(crate) mod dns;
pub(crate) mod dns_script;
pub(crate) mod fakedns;
pub(crate) mod finalrule;
#[cfg(unix)]
pub(crate) mod find_process;
#[cfg(windows)]
#[path = "find_process_windows.rs"]
pub(crate) mod find_process;
pub(crate) mod geoip;
pub(crate) mod geosite;
pub(crate) mod inbound_stack;
pub(crate) mod lua_geodata;
pub(crate) mod origdst;
pub(crate) mod proctable;
pub(crate) mod resolv;
pub(crate) mod route;
pub(crate) mod route_script;
pub(crate) mod sniff;
pub(crate) mod sockopt;
pub(crate) mod webhook;
pub(crate) mod xdns;
pub(crate) mod xicmp;
