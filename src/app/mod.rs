//! rxray 运行期实现，按职责拆分自主入口 `main.rs`。

/// 传输流类型：TCP/TLS 之上的统一读写包装。
pub(crate) mod stream;

/// 日志与告警：级别、时间戳、监听行、创建期告警队列。
pub(crate) mod log;

/// 命令行解析与配置文件发现。
pub(crate) mod cli;

/// 配置校验：入站/出站/传输/策略/掩码链的构建期检查。
pub(crate) mod validate;

/// 配置加载：版本比较、单文件加载与批量路径加载。
pub(crate) mod loader;

/// 进程启动：参数分发、日志初始化、各子命令入口。
pub(crate) mod boot;

/// DNS 配置：服务器地址解析、hosts、按出站规则的解析器。
pub(crate) mod dnsconf;

/// 出站代理抽象：ProxyOut、直连处理与 UDP 分派。
pub(crate) mod outbound;

/// 直连 UDP 转发与 NAT 会话。
pub(crate) mod udpdirect;

/// `wireguard` 入站：UDP 握手、会话表与内层包注入 L3 栈。
pub(crate) mod wginbound;

/// `tun` 入站：TUN 设备读写循环，与 wireguard 共用 L3 数据面。
#[cfg(unix)]
pub(crate) mod tuninbound;

/// Windows WFP 规则规划（纯逻辑，Windows 后端拿到 LUID 后消费）。
pub(crate) mod tun_wfp;

#[cfg(windows)]
#[path = "tun_wfp_win.rs"]
pub(crate) mod tun_wfp_win;
#[cfg(windows)]
#[path = "tuninbound_windows.rs"]
pub(crate) mod tuninbound;
#[cfg(windows)]
#[path = "tun_wintun.rs"]
pub(crate) mod wintun;

/// 运行期总装配：从配置到各入站监听任务。
pub(crate) mod run;

/// 入站服务端：trojan 入站与 hysteria 入站配置。
pub(crate) mod inbounds;

/// 入站分派：传输握手、协议代理与错误日志。
pub(crate) mod dispatch;

/// 出站实例构建。
pub(crate) mod proxies;

/// 出站健康观测与探测。
pub(crate) mod observatory;

/// VLESS 反向代理（portal / bridge）。
pub(crate) mod reverse;

/// 服务端主循环：监听、接入与关闭。
pub(crate) mod runserver;

/// 传输层构建期校验：warp/kcp/xhttp/tls 等。
pub(crate) mod checks;

pub(crate) mod proxyprotocol;
/// 出站传输拨号：xmux、mux 池、http2/http3/grpc/ws。
pub(crate) mod transport;

/// 出站 UDP：vmess/dokodemo/分片与回包。
pub(crate) mod udp;

/// 路由与访问上下文：Ctx、Target 与 misc 出站。
pub(crate) mod router;

/// socks 出站握手与 UDP 中继。
pub(crate) mod policy;
pub(crate) mod socksout;

/// 启动就绪门闸（`core: Xray … started` 的打印时机）。
pub(crate) mod startup;

/// 单连接服务入口 handle()。
pub(crate) mod serve;

/// 单元测试。
#[cfg(test)]
mod tests;
