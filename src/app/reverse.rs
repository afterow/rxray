//! VLESS 反向代理（`docs/xray-docs-next/docs/document/level-2/vless_reverse.md`）。
//!
//! 两条链路：
//!
//! - **portal（公网侧）**：VLESS 入站里带 `reverse.tag` 的用户发 `rvs`（命令 `0x04`）时，
//!   这条连接就是反向通道。官方把每个通道包成 `mux.ClientWorker` 放进 per-tag 的池子，
//!   并把该 tag 注册成一个出站；用户流量命中这个 tag 时，从池里挑连接数最少的 worker
//!   开一条 mux 子流送过去。
//! - **bridge（内网侧）**：VLESS 出站带 `reverse.tag` 时主动向 portal 拨一条 `rvs`
//!   连接，然后在这条连接上做 mux 服务端，收到子流就按目标地址在本机分发。
//!
//! 两端互不认识对方的 tag：建立对应关系的是同一条反向连接本身（同 uuid）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::AsyncReadExt;

use crate::mux::{self, Target, Worker};
use crate::StreamSettings;

/// 一个 `reverse.tag` 对应的反向通道池。
pub(crate) struct Portal {
    #[allow(dead_code)]
    pub(crate) tag: String,
    workers: Mutex<Vec<Arc<Worker>>>,
}

static PORTALS: OnceLock<Mutex<HashMap<String, Arc<Portal>>>> = OnceLock::new();

fn portals() -> &'static Mutex<HashMap<String, Arc<Portal>>> {
    PORTALS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 新的反向通道接进来时挂到 tag 的池子里。
pub(crate) fn register_portal(tag: &str, worker: Arc<Worker>) {
    let portal = {
        let mut g = portals().lock().unwrap();
        if let Some(p) = g.get(tag) {
            Arc::clone(p)
        } else {
            let p = Arc::new(Portal {
                tag: tag.to_string(),
                workers: Mutex::new(Vec::new()),
            });
            g.insert(tag.to_string(), Arc::clone(&p));
            p
        }
    };
    let mut list = portal.workers.lock().unwrap();
    list.retain(|w| w.is_alive());
    list.push(worker);
}

/// 该 tag 是不是一个反向代理出站（运行期注册的）。
pub(crate) fn portal_for(tag: &str) -> Option<Arc<Portal>> {
    portals().lock().unwrap().get(tag).cloned()
}

/// 是否有任何 portal 已经注册（没有时不必进这条分支）。
#[allow(dead_code)]
pub(crate) fn any_portal() -> bool {
    !portals().lock().unwrap().is_empty()
}

impl Portal {
    /// 挑连接数最少的存活通道开一条子流（官方 `picker` 的 `minActive`）。
    pub(crate) fn open(&self, host: &str, port: u16) -> std::io::Result<mux::MuxSession> {
        let best = {
            let mut list = self.workers.lock().unwrap();
            list.retain(|w| w.is_alive());
            list.iter()
                .min_by_key(|w| w.active())
                .map(Arc::clone)
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "reverse: no available portal worker",
                    )
                })?
        };
        best.open_session(Target::new(host, port))
    }
}

/// bridge 侧的一条反向通道的参数。
#[derive(Clone)]
pub(crate) struct BridgeSpec {
    pub(crate) tag: String,
    pub(crate) server: String,
    pub(crate) uuid: [u8; 16],
    pub(crate) flow: Option<String>,
    pub(crate) ss: StreamSettings,
    pub(crate) via: Option<std::net::IpAddr>,
}

/// 启动 bridge 的常驻 monitor：连上就做 mux 服务端，断了 2 秒后重连
/// （官方 `app/reverse/bridge.go` 的 worker 监控周期）。
pub(crate) fn spawn_bridge(spec: BridgeSpec) {
    // 配置校验/单测等非运行期上下文里没有 reactor，静默跳过。
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        loop {
            match bridge_once(&spec).await {
                Ok(()) => {}
                Err(e) => {
                    crate::log_line(
                        crate::LogLevel::Warning,
                        &format!(
                            "app/reverse: bridge {} to {} failed > {e}",
                            spec.tag, spec.server
                        ),
                    );
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });
}

async fn bridge_once(spec: &BridgeSpec) -> std::io::Result<()> {
    let mut stream =
        crate::app::transport::open_transport(&spec.server, &spec.ss, spec.via).await?;
    crate::proto::vless::write_rvs_request(&mut stream, &spec.uuid, spec.flow.as_deref()).await?;
    // VLESS 响应头：version + addon 长度 + addons。portal 回 `[0, 0]`。
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[1] > 0 {
        let mut addons = vec![0u8; head[1] as usize];
        stream.read_exact(&mut addons).await?;
    }
    // 这条连接之后就是 mux 服务端：每个子流按帧里的目标地址在本机分发。
    crate::proto::mux::serve(stream, None, None).await
}
