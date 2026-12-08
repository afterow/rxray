//! `tun` 入站的 Windows 入口：实现都在 [`super::wintun`]。

use std::sync::Arc;

use crate::*;

pub(crate) async fn start(
    ctx: Arc<Ctx>,
    tun: config::TunInbound,
    tag: &str,
) -> Result<tokio::task::JoinHandle<()>, String> {
    super::wintun::start(ctx, tun, tag).await
}
