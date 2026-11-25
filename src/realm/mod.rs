//! `finalmask.udp.realm`：STUN 打洞 + HTTP 信令的 NAT 穿透层（官方 `finalmask/realm`）。
//!
//! 批次45 覆盖**配置期**（`Realm.Build` 的全部校验，含 Go `url.Parse` 的报错文案）
//! 与**协议层**（STUN binding 收发、打洞包的编解码/混淆、候选地址过滤与对称 NAT 扩展）。
//! 运行期（信令 client/server、打洞状态机、socket 包装）在后续批次接入，见 KNOWN-DIFF。

pub mod config;
pub mod punch;
pub mod stun;

pub use config::{PortMappingCfg, RealmCfg};
pub use punch::{PunchMetadata, PunchPacket, PunchPacketType};
