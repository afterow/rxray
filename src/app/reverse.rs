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
    /// 子流要按本机 routing 分发（`inboundTag` 就是 `tag`），所以必须拿到 dispatcher 上下文。
    pub(crate) ctx: std::sync::Arc<crate::Ctx>,
}

/// 启动配置里所有带 `settings.reverse.tag` 的 VLESS 出站（bridge 端）。
///
/// 必须在 `Ctx` 就绪之后调用：子流的分发要用到路由表与出站列表。
pub(crate) fn start_bridges(cfg: &crate::config::Config, ctx: std::sync::Arc<crate::Ctx>) {
    for ob in &cfg.outbounds {
        if ob.protocol != "vless" {
            continue;
        }
        let st = ob.settings.clone().unwrap_or_default();
        let Some(rtag) = st.reverse.as_ref().and_then(|r| r.tag.clone()) else {
            continue;
        };
        // 官方 vless outbound 两种写法：`settings.vnext[0]` 与扁平 `address/port/id`。
        let endpoint = match st.vnext.as_ref().and_then(|l| l.first()) {
            Some(v) => v.users.first().map(|u| {
                (
                    format!("{}:{}", v.address.clone().unwrap_or_default(), v.port),
                    u.id.clone(),
                    u.flow.clone(),
                    v.address.clone().unwrap_or_default(),
                )
            }),
            None => match (
                st.address.as_ref().and_then(|a| a.text()),
                st.port,
                st.id.clone(),
            ) {
                (Some(addr), Some(p), Some(id)) => Some((
                    format!("{addr}:{p}"),
                    id,
                    st.flow.clone().unwrap_or_default(),
                    addr,
                )),
                _ => None,
            },
        };
        let Some((server, id, flow, _addr)) = endpoint else {
            continue;
        };
        let flow = if flow.is_empty() { None } else { Some(flow) };
        let Ok(uuid) = crate::config::parse_uuid(&id) else {
            continue;
        };
        // 与该出站共用同一份 streamSettings（tls/ws/xhttp 等），拨号逻辑与普通出站一致。
        let ss = ob.stream_settings.clone().unwrap_or_default();
        spawn_bridge(BridgeSpec {
            tag: rtag,
            server,
            uuid,
            flow,
            ss,
            via: None,
            ctx: std::sync::Arc::clone(&ctx),
        });
    }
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
    // 这条连接之后就是 mux 服务端：每个子流按本机 routing 分发
    // （官方 `app/reverse/bridge.go` 交给 `handler.Process`，即 dispatcher）。
    // `flow: xtls-rprx-vision` 时官方 portal 的下行是填充块（响应头 2 字节
    // 已单独读掉，故 ack 为 0）；rxray 自己的 portal 发裸流，
    // `Unpad::push` 初始态对两种走法都自适应。
    let stream = if spec.flow.as_deref() == Some("xtls-rprx-vision") {
        crate::vision::UnpadReader::server(stream, spec.uuid)
    } else {
        crate::vision::UnpadReader::raw(stream)
    };
    let route = crate::mux::BridgeRoute {
        ctx: std::sync::Arc::clone(&spec.ctx),
        in_tag: spec.tag.clone(),
    };
    crate::proto::mux::serve(stream, None, None, Some(route)).await
}
