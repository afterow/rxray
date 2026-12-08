//! `finalmask.udp.xicmp`：把 UDP 载荷伪装成 ICMP echo（官方
//! `transport/internet/finalmask/xicmp`，批次 44）。
//!
//! 客户端把 `[clientID(8)][payload]` 塞进 echo request 的 data 段，服务端按
//! `clientID → 伪地址 fd00::<8B>:0` 记住 `(id, seq, 对端地址, 回包源地址)`，
//! 回程用 echo reply 把裸 payload 带回。`dgram` 决定传输层：`true` 走非特权
//! ICMP datagram socket（Linux 的 ping socket，id 由内核按本地端口改写），
//! `false` 走 raw ICMP（需要 `CAP_NET_RAW`）。
//!
//! 环境限制：本容器 `CapEff=0` 且 bounding set 不含 `CAP_NET_RAW`，raw ICMP
//! 打不开，因此官方服务端（Linux 恒用 raw）在此无法启动；端到端用「等价
//! ICMP 传输」在进程内跑真实 QUIC，见 `artifacts/logs/9-63-xicmp.log`。

pub mod config;
pub mod icmp;
pub mod link;
pub mod netip;
#[cfg(unix)]
pub mod os;
#[cfg(windows)]
#[path = "os_windows.rs"]
pub mod os;
pub mod socket;

pub use config::XicmpCfg;
pub use socket::{XicmpClientSocket, XicmpServerSocket};
