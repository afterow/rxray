//! rxray 入口：模块声明、全局预导入与进程启动。

// ---- 内核模块：按功能分组 ----
mod proto;
mod transport;
mod conf;
mod net;
mod obs;
mod util;

// ---- 运行期模块 ----
mod app;

// 分组内的模块统一回挂到 crate 根，`crate::<模块名>` 的写法在各处保持不变。
pub(crate) use proto::*;
pub(crate) use transport::*;
pub(crate) use conf::*;
pub(crate) use net::*;
pub(crate) use obs::*;
pub(crate) use util::*;
pub(crate) use app::{
    stream::*,
    log::*,
    cli::*,
    validate::*,
    loader::*,
    boot::*,
    dnsconf::*,
    outbound::*,
    udpdirect::*,
    run::*,
    inbounds::*,
    dispatch::*,
    proxies::*,
    observatory::*,
    runserver::*,
    checks::*,
    transport::*,
    udp::*,
    router::*,
    socksout::*,
    serve::*,
};

// ---- 全局预导入 ----
// 各 `app::*` 模块统一 `use crate::*;`，公共类型（配置、IO、原子量、时间）在这里
// 一次性放出，避免每个模块重复写同一串 `use`。
pub(crate) use config::{parse_reality_privkey, parse_reality_pubkey, parse_uuid, StreamSettings, Config};
pub(crate) use std::io;
pub(crate) use std::pin::Pin;
pub(crate) use std::task::{Context, Poll};
pub(crate) use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
pub(crate) use tokio::net::{TcpListener, TcpStream};
pub(crate) use x25519_dalek::StaticSecret;
pub(crate) use std::sync::Arc;

pub(crate) use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
pub(crate) use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
pub(crate) use std::path::PathBuf;
pub(crate) use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
pub(crate) use std::sync::{Mutex, OnceLock};
pub(crate) use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub(crate) use tokio::net::UdpSocket;

fn main() {
    // `handle` 的各出站分支把 `open_transport`（future 体积很大）包进了重试循环，
    // 直接把 `handle` 的 future 撑大；tokio 默认 2MB 的 worker 栈会 stack overflow
    // （批次 390 的 vless_tcp_forward 复现）。官方 Go 协程栈可增长，这里给足 16MB。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(16 * 1024 * 1024)
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
}
