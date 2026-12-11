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

use crate::util::lockok::LockOk;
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
        let mut g = portals().lock_ok();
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
    let mut list = portal.workers.lock_ok();
    list.retain(|w| w.is_alive());
    let worker = Arc::clone(&worker);
    list.push(Arc::clone(&worker));
    drop(list);
    // 官方 `app/reverse/portal.go` 的 `NewPortalWorker`：通道建立后立刻起一个
    // 2 秒周期的心跳任务，在一条 `reverse:0` 子流上写 Control 消息。
    spawn_control(worker);
}

/// 内部域：官方 `app/reverse/reverse.go` 的 `internalDomain = "reverse"`。
/// portal 发往这个域名的 mux 子流是 Control 心跳，bridge 侧只解析不转发。
pub(crate) const INTERNAL_DOMAIN: &str = "reverse";

/// 心跳一条 Control 消息。官方用 protobuf（`app/reverse/config.proto`）：
/// `state` 是 field 1（varint），`FillInRandom` 再塞一段随机 bytes 当 field 2。
fn control_bytes(state: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.push(0x08); // field 1, wire type 0 (varint)
                    // protobuf 的 varint：state ≥ 0x80 必须写成两字节，否则高位会被当成续位。
    let mut v = u64::from(state);
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let rnd = nanos.to_le_bytes();
    out.push(0x12); // field 2, wire type 2 (length-delimited)
    out.push(rnd.len() as u8);
    out.extend_from_slice(&rnd);
    out
}

/// 解析一条 Control 消息，返回 `(state, 消费字节数)`。
/// 只认 field 1 的 varint（官方 bridge 的 `handleInternalConn` 也只看 `State`）。
pub(crate) fn parse_control(buf: &[u8]) -> Option<(u8, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        let key = buf[i];
        let field = key >> 3;
        let wire = key & 0x07;
        match wire {
            0 => {
                let (val, used) = read_varint(&buf[i + 1..])?;
                let end = i + 1 + used;
                if field == 1 {
                    return Some((val as u8, end));
                }
                i = end;
            }
            2 => {
                let (len, used) = read_varint(&buf[i + 1..])?;
                let end = i + 1 + used + len as usize;
                if end > buf.len() {
                    return None;
                }
                i = end;
            }
            _ => return None,
        }
    }
    None
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (i, b) in buf.iter().enumerate().take(10) {
        val |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

fn spawn_control(worker: Arc<Worker>) {
    let Ok(_) = tokio::runtime::Handle::try_current() else {
        return;
    };
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        // 官方只建一条控制子流（`NewPortalWorker` 里 `client.Dispatch` 一次）。
        let Ok(mut sess) = worker.open_session(Target::new(INTERNAL_DOMAIN, 0)) else {
            return;
        };
        let mut counter = 0u32;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if !worker.is_alive() {
                break;
            }
            // 官方 `heartbeat`：`counter = (counter+1) % 5`，只有 `counter == 1`
            // 或 draining 时才真的写一条（即每 10 秒一条）。
            let draining = worker.active() > 256;
            counter = (counter + 1) % 5;
            if draining || counter == 1 {
                let msg = control_bytes(if draining { 1 } else { 0 });
                if sess.write_all(&msg).await.is_err() {
                    break;
                }
            }
            if draining {
                break;
            }
        }
    });
}

/// 该 tag 是不是一个反向代理出站（运行期注册的）。
pub(crate) fn portal_for(tag: &str) -> Option<Arc<Portal>> {
    portals().lock_ok().get(tag).cloned()
}

/// 是否有任何 portal 已经注册（没有时不必进这条分支）。
#[allow(dead_code)]
pub(crate) fn any_portal() -> bool {
    !portals().lock_ok().is_empty()
}

impl Portal {
    /// 挑连接数最少的存活通道开一条子流（官方 `picker` 的 `minActive`）。
    pub(crate) fn open(&self, host: &str, port: u16) -> std::io::Result<mux::MuxSession> {
        let best = {
            let mut list = self.workers.lock_ok();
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
    // access 行的 `from` 用反向连接的对端地址（官方取 `conn.RemoteAddr()`）。
    // `open_transport` 不透出底层 socket，这里按配置的 server 解析一次：
    // 配置就是 IP:port 时与官方逐字一致，域名则取解析结果。
    let peer = tokio::net::lookup_host(spec.server.as_str())
        .await
        .ok()
        .and_then(|mut it| it.next());
    let route = crate::mux::BridgeRoute {
        ctx: std::sync::Arc::clone(&spec.ctx),
        in_tag: spec.tag.clone(),
        peer,
    };
    crate::proto::mux::serve(stream, None, None, Some(route)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_roundtrip_active_and_drain() {
        // 官方 `app/reverse/config.proto`：`Control{ state: field 1 (varint),
        // random: field 2 (bytes) }`。`heartbeat` 只在这里回填状态。
        let active = control_bytes(0);
        assert_eq!(active[0], 0x08);
        assert_eq!(active[1], 0);
        assert_eq!(parse_control(&active).map(|(s, _)| s), Some(0));

        let drain = control_bytes(1);
        assert_eq!(parse_control(&drain).map(|(s, _)| s), Some(1));

        // 只解出一个字段：field 2（随机填充）不参与状态判断。
        let (state, used) = parse_control(&active).unwrap();
        assert_eq!(state, 0);
        assert_eq!(used, 2);
    }

    #[test]
    fn parse_control_ignores_unknown_fields_first() {
        // 官方 `FillInRandom` 可能把随机字段放前面：field 2 → field 1。
        let mut buf = Vec::new();
        buf.push(0x12);
        buf.push(3);
        buf.extend_from_slice(b"xyz");
        buf.push(0x08);
        buf.push(1);
        assert_eq!(parse_control(&buf).map(|(s, _)| s), Some(1));
        // 不完整（只有半个字段）时不能误判。
        assert_eq!(parse_control(&[0x08]), None);
        assert_eq!(parse_control(&[0x12, 5, 1]), None);
    }
    #[test]
    fn varint_limits() {
        assert_eq!(read_varint(&[]), None);
        assert_eq!(read_varint(&[0x7f]), Some((127, 1)));
        assert_eq!(read_varint(&[0x80, 0x01]), Some((128, 2)));
        // 十字节都带续位 → 放弃（protobuf 的 varint 上限）。
        assert_eq!(read_varint(&[0x80; 10]), None);
        // 第 10 字节无续位时恰好拼出 u64::MAX。
        let mut max = vec![0xffu8; 9];
        max.push(0x01);
        assert_eq!(read_varint(&max), Some((u64::MAX, 10)));
    }

    #[test]
    fn parse_control_state_truncation_and_consumed() {
        assert_eq!(parse_control(&[]), None);
        assert_eq!(parse_control(&[0x08]), None, "只有 key 没有值");
        assert_eq!(parse_control(&[0x08, 0x00]), Some((0, 2)));
        assert_eq!(parse_control(&[0x08, 0xFF, 0x01]), Some((255, 3)));

        // 官方 Control.state 是 int32，rxray 只取低 8 位：300 → 44。
        assert_eq!(parse_control(&[0x08, 0xAC, 0x02]), Some((44, 3)));

        // 前面的未知 varint 字段被跳过，消费字节数包含它。
        assert_eq!(parse_control(&[0x10, 0x05, 0x08, 0x01]), Some((1, 4)));
    }

    #[test]
    fn parse_control_rejects_bad_wire_and_overlong_len() {
        // wire type 5（fixed32）不在支持范围。
        assert_eq!(parse_control(&[0x0D, 0, 0, 0, 0]), None);
        // 声明的 length-delimited 长度超过缓冲。
        assert_eq!(parse_control(&[0x12, 0x05, 0x01, 0x02]), None);
        // 合法的 field 2 跳过之后还能读到 field 1。
        assert_eq!(
            parse_control(&[0x12, 0x02, 0xAA, 0xBB, 0x08, 0x01]),
            Some((1, 6))
        );
        // 只有 field 1 且是 length-delimited 形态：跳过之后缓冲耗尽。
        assert_eq!(parse_control(&[0x0A, 0x01, 0x00]), None);
    }

    #[test]
    fn control_bytes_shape() {
        for state in [0u8, 1, 127, 128, 255] {
            let msg = control_bytes(state);
            let state_len = if state < 0x80 { 1 } else { 2 };
            assert_eq!(
                msg.len(),
                1 + state_len + 2 + 4,
                "state={state} 时字长：field1 key + varint + field2 key/len + 4 字节随机"
            );
            assert_eq!(msg[0], 0x08);
            assert_eq!(&msg[1 + state_len..3 + state_len], &[0x12, 4]);
            let (got, used) = parse_control(&msg).unwrap();
            assert_eq!(got, state);
            assert_eq!(used, 1 + state_len);
        }
    }

    #[test]
    fn unregistered_portal_is_none() {
        assert!(portal_for("rxray-no-such-reverse-tag").is_none());
    }
}
