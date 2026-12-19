//! rxray 入口：模块声明、全局预导入与进程启动。
//!
//! 各协议/传输模块保留官方完整表面（常量、构造器、setter、未接线的分支），
//! 不全部从启动路径可达，故 `dead_code` 在六个分组模块内各自放行；crate 根与
//! 运行期 `app/` 不加放行，真正的死代码仍会在这里报出来。
// clippy：协议/传输模块按官方 Go 实现直译，函数签名天然是「多参数 + 深嵌套泛型」，
// 拆成参数结构体或类型别名只会离官方代码更远，这两类签名类 lint 在 crate 级放行。
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

// ---- 内核模块：按功能分组 ----
mod conf;
mod net;
mod obs;
mod proto;
mod transport;
mod util;

// ---- 运行期模块 ----
#[warn(dead_code)]
mod app;

// 分组内的模块统一回挂到 crate 根，`crate::<模块名>` 的写法在各处保持不变。
pub(crate) use app::{
    boot::*, checks::*, cli::*, dispatch::*, dnsconf::*, inbounds::*, loader::*, log::*,
    observatory::*, outbound::*, proxies::*, router::*, run::*, runserver::*, serve::*,
    socksout::*, stream::*, transport::*, tuninbound, udp::*, udpdirect::*, validate::*, wginbound,
};
pub(crate) use conf::*;
pub(crate) use net::*;
pub(crate) use obs::*;
pub(crate) use proto::*;
pub(crate) use transport::*;
pub(crate) use util::*;

// ---- 全局预导入 ----
// 各 `app::*` 模块统一 `use crate::*;`，公共类型（配置、IO、原子量、时间）在这里
// 一次性放出，避免每个模块重复写同一串 `use`。
pub(crate) use config::{
    parse_reality_privkey, parse_reality_pubkey, parse_uuid, Config, StreamSettings,
};
pub(crate) use std::io;
pub(crate) use std::pin::Pin;
pub(crate) use std::sync::Arc;
pub(crate) use std::task::{Context, Poll};
pub(crate) use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
pub(crate) use tokio::net::{TcpListener, TcpStream};
pub(crate) use x25519_dalek::StaticSecret;

fn main() {
    // 配置深度上限是官方的 10000 层：`serde_json::Value` 的解析/遍历/Drop 都是递归的，
    // 主线程默认 8MB 栈在几千层就会溢出。整体挪到 256MB 栈的线程上跑。
    let child = std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(real_main)
        .expect("failed to spawn main thread");
    let code = child.join().unwrap_or(1);
    std::process::exit(code);
}

fn real_main() -> i32 {
    // 官方 `common/xudp.init.0` 在包初始化阶段就解 `XRAY_XUDP_BASEKEY`，
    // 值不合法直接 panic（连 `xray version` 都起不来）。这里放在同样早的位置：
    // 打出官方原文并按其退出码 2 结束。
    if let Some(e) = app::policy::xudp_basekey_panic() {
        eprintln!("panic: {e}");
        eprintln!();
        eprintln!("goroutine 1 [running]:");
        eprintln!("github.com/xtls/xray-core/common/xudp.init.0()");
        std::process::exit(2);
    }
    // `handle` 的各出站分支把 `open_transport`（future 体积很大）包进了重试循环，
    // 直接把 `handle` 的 future 撑大；tokio 默认 2MB 的 worker 栈会 stack overflow
    // （批次 390 的 vless_tcp_forward 复现）。官方 Go 协程栈可增长，这里给足 16MB。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(16 * 1024 * 1024)
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
    0
}
