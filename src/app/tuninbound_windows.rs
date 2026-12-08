//! `tun` 入站的 Windows 桩。
//!
//! 官方 Windows 后端基于 Wintun（`wintun.dll`）并提供 WFP 泄漏拦截；rxray
//! 目前只有 Linux TUN 后端，因此 Windows 上明确拒绝启动，而不是静默成功。

use std::sync::Arc;

use crate::*;

pub(crate) async fn start(
    _ctx: Arc<Ctx>,
    _tun: config::TunInbound,
    _tag: &str,
) -> Result<tokio::task::JoinHandle<()>, String> {
    Err("tun inbound is not implemented on Windows".to_string())
}
