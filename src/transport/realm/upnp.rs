//! 官方 `libp2p/go-nat` 的 UPnP-IGD 分支：SSDP 找网关 → 读设备描述拿
//! `WANIPConnection`/`WANPPPConnection` 的 controlURL → SOAP 建端口映射。
//!
//! 与 go-nat 对齐：遍历 SSDP 应答里的**每一个** LOCATION、跳过没有
//! `WANIPConnection/WANPPPConnection` 的设备，controlURL 优先按设备描述里的
//! `<URLBase>` 再按 LOCATION 的 origin 解析（批次 84 / 9-103）。
//!
//! 仍有的简化：XML 用容错标签扫描而非完整 DOM，嵌套
//! 命名空间前缀只做去前缀处理；SOAP 报文用最小 XML 拼接。

use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub const SSDP_ADDR: SocketAddrV4 =
    SocketAddrV4::new(std::net::Ipv4Addr::new(239, 255, 255, 250), 1900);
pub const DESCRIPTION: &str = "hysteria-realm";

/// 从 SSDP 应答文本里取 `LOCATION:`（官方 go-nat 同样只看这个头）。
pub fn parse_ssdp_locations(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("location") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .filter(|v| !v.is_empty())
        .collect()
}

/// 官方 `go-nat` 的顺序：先 `WANIPConnection:1`，再 `WANPPPConnection:1`；
/// 每个 `<service>` 块都看（含 `deviceList` 里的嵌入式设备）。
///
/// 解析走 `src/realm/xmldom.rs` 的元素树（本地名匹配、实体解码），不再扫字符串。
/// 命中的 IGD 服务：`service` 是 `WANIPConnection`/`WANPPPConnection`，
/// `control_url` 已按 `<URLBase>`（缺失时按 LOCATION）解析成绝对 URL。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpnpService {
    pub service: &'static str,
    pub control_url: String,
}

/// 官方 `go-nat` 的顺序：先 `WANIPConnection:1`，再 `WANPPPConnection:1`；
/// 每个 `<service>` 块都看（含 `deviceList` 里的嵌入式设备）。
///
/// 解析走 `src/realm/xmldom.rs` 的元素树（本地名匹配、实体解码），不再扫字符串。
pub fn parse_control_url(xml: &str, location: &str) -> Option<UpnpService> {
    let root = super::xmldom::parse(xml)?;
    // 设备描述里的 `<URLBase>` 优先，缺省（或为空）时用 LOCATION 的 origin。
    let url_base = root
        .find("URLBase")
        .map(|e| e.text.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| location.to_string());
    let mut services: Vec<&super::xmldom::Element> = Vec::new();
    root.find_all("service", &mut services);
    for svc in ["WANIPConnection", "WANPPPConnection"] {
        let want = format!("urn:schemas-upnp-org:service:{svc}:1");
        for block in &services {
            let st = block.text_of("serviceType").unwrap_or("");
            if !st.trim().eq_ignore_ascii_case(&want) {
                continue;
            }
            let Some(ctl) = block.text_of("controlURL") else {
                continue;
            };
            return Some(UpnpService {
                service: svc,
                control_url: resolve_url(&url_base, ctl),
            });
        }
    }
    None
}

/// 按 `net/url.ResolveReference` 语义把 controlURL 拼到 URLBase/LOCATION 上：
/// 绝对 URL 原样返回；以 `/` 开头的相对路径落到 origin；其余相对路径落到 base
/// 的**目录**（base 自身是目录时直接拼，否则替换最后一段）。
pub fn resolve_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let path_start = base[scheme_end..].find('/').map(|i| scheme_end + i);
    let origin = match path_start {
        Some(i) => &base[..i],
        None => base,
    };
    if path.starts_with('/') {
        return format!("{origin}{path}");
    }
    match path_start {
        None => format!("{origin}/{path}"),
        Some(i) => {
            let base_path = &base[i..];
            if base_path.ends_with('/') {
                format!("{origin}{base_path}{path}")
            } else {
                let dir = base_path
                    .rfind('/')
                    .map(|j| &base_path[..=j])
                    .unwrap_or("/");
                format!("{origin}{dir}{path}")
            }
        }
    }
}

/// `http://host[:port]/path` → (host, port, path)。
fn split_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported url: {url}"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|e| e.to_string())?),
        None => (hostport.to_string(), 80),
    };
    Ok((host, port, path))
}

/// 一请求一连接的极简 HTTP/1.1 客户端（只给 UPnP 的 SOAP/描述文档用）。
pub async fn http_request(
    url: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: &str,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let (host, port, path) = split_http_url(url)?;
    let fut = async {
        let mut s = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| e.to_string())?;
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        req.push_str(body);
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = match text.split_once("\r\n\r\n") {
            Some(v) => v,
            None => (text.as_str(), ""),
        };
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| "bad http status line".to_string())?;
        Ok((status, body.to_string()))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "timeout".to_string())?
}

fn soap_envelope(service: &str, action: &str, inner: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="urn:schemas-upnp-org:service:{service}:1">{inner}</u:{action}></s:Body></s:Envelope>"#
    )
}

fn xml_escape(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// UPnP 网关：controlURL + 本机内网地址（`NewInternalClient` 要用）。
#[derive(Clone, Debug)]
pub struct UpnpGateway {
    control_url: String,
    service: &'static str,
    internal_ip: IpAddr,
}

impl UpnpGateway {
    /// 测试/手工构造：service 由 controlURL 推断（等价旧行为）。
    pub fn new(control_url: String, internal_ip: IpAddr) -> Self {
        let service = if control_url.contains("WANPPPConnection") {
            "WANPPPConnection"
        } else {
            "WANIPConnection"
        };
        Self {
            control_url,
            service,
            internal_ip,
        }
    }

    /// 按设备描述解析出来的服务构造（service 与 controlURL 严格来自同一 `<service>` 块）。
    pub fn from_service(svc: UpnpService, internal_ip: IpAddr) -> Self {
        Self {
            control_url: svc.control_url,
            service: svc.service,
            internal_ip,
        }
    }

    pub fn gateway_type(&self) -> &'static str {
        "UPnP"
    }

    /// SSDP M-SEARCH → 逐个 LOCATION 拉设备描述 → 取第一个带 IGD 服务的设备。
    pub async fn discover(internal_ip: IpAddr, timeout: Duration) -> Result<Self, String> {
        let locations = ssdp_locations(timeout).await?;
        Self::discover_from(locations, internal_ip, timeout).await
    }

    /// 从给定的 LOCATION 列表里挑第一个带 IGD 服务的设备（单测直接喂列表）。
    pub async fn discover_from(
        locations: Vec<String>,
        internal_ip: IpAddr,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut last = if locations.is_empty() {
            String::from("no UPnP device")
        } else {
            String::from("no WANIPConnection/WANPPPConnection service")
        };
        for loc in locations {
            let desc = match http_request(&loc, "GET", &[], "", timeout).await {
                Ok((200, body)) => body,
                Ok((code, _)) => {
                    last = format!("device description HTTP {code}");
                    continue;
                }
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            if let Some(svc) = parse_control_url(&desc, &loc) {
                return Ok(Self::from_service(svc, internal_ip));
            }
            last = "no WANIPConnection/WANPPPConnection service".to_string();
        }
        Err(last)
    }

    async fn soap(
        &self,
        service: &str,
        action: &str,
        inner: &str,
        timeout: Duration,
    ) -> Result<String, String> {
        let body = soap_envelope(service, action, inner);
        let soap_action = format!("\"urn:schemas-upnp-org:service:{service}:1#{action}\"");
        let (code, text) = http_request(
            &self.control_url,
            "POST",
            &[
                ("Content-Type", "text/xml; charset=\"utf-8\""),
                ("SOAPAction", &soap_action),
            ],
            &body,
            timeout,
        )
        .await?;
        if code != 200 || text.contains("<s:Fault>") || text.contains("UPnPError") {
            return Err(format!("UPnP {action} failed: HTTP {code} {}", text.trim()));
        }
        Ok(text)
    }

    /// `AddPortMapping`：把 UDP 内网端口映射到同一外网端口。
    pub async fn add_mapping(
        &self,
        internal_port: u16,
        lifetime: Duration,
        timeout: Duration,
    ) -> Result<(), String> {
        let lease = lifetime.as_secs().min(u32::MAX as u64);
        let service = self.service;
        let inner = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{internal_port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{lease}</NewLeaseDuration>",
            self.internal_ip,
            xml_escape(DESCRIPTION)
        );
        self.soap(service, "AddPortMapping", &inner, timeout)
            .await
            .map(|_| ())
    }

    /// 外网 IPv4（`GetExternalIPAddress` 的 `NewExternalIPAddress`）。
    pub async fn external_ip(&self, timeout: Duration) -> Result<IpAddr, String> {
        let service = self.service;
        let text = self
            .soap(service, "GetExternalIPAddress", "", timeout)
            .await?;
        let root = super::xmldom::parse(&text)
            .ok_or_else(|| "UPnP GetExternalIPAddress: bad xml".to_string())?;
        let v = root
            .text_of("NewExternalIPAddress")
            .ok_or_else(|| "UPnP GetExternalIPAddress: no NewExternalIPAddress".to_string())?;
        v.parse::<IpAddr>()
            .map_err(|_| format!("UPnP GetExternalIPAddress: bad address {v}"))
    }

    /// `DeletePortMapping`（best-effort）。
    pub async fn delete_mapping(
        &self,
        internal_port: u16,
        timeout: Duration,
    ) -> Result<(), String> {
        let service = self.service;
        let inner = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{internal_port}</NewExternalPort><NewProtocol>UDP</NewProtocol>"
        );
        self.soap(service, "DeletePortMapping", &inner, timeout)
            .await
            .map(|_| ())
    }
}

/// SSDP M-SEARCH（ST=IGD），收集首个超时窗口内的全部应答 LOCATION。
async fn ssdp_locations(timeout: Duration) -> Result<Vec<String>, String> {
    let sock = UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|e| e.to_string())?;
    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    // 官方 go-nat 发一次 M-SEARCH 后在超时窗内收；这里每 1/3 超时重发一次提高命中率。
    let deadline = tokio::time::Instant::now() + timeout;
    let mut locs = Vec::new();
    let mut next_send = tokio::time::Instant::now();
    let mut buf = [0u8; 2048];
    let mut interval = (timeout / 3).max(Duration::from_millis(200));
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        if now >= next_send {
            sock.send_to(msg.as_bytes(), SocketAddr::V4(SSDP_ADDR))
                .await
                .map_err(|e| e.to_string())?;
            next_send = now + interval;
            interval = (interval * 2).min(Duration::from_secs(2));
        }
        let wait = (next_send - now)
            .max(Duration::from_millis(50))
            .min(deadline - now);
        if let Ok(Ok((n, _))) = tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            for l in parse_ssdp_locations(&text) {
                if !locs.contains(&l) {
                    locs.push(l);
                }
            }
            if !locs.is_empty() {
                break;
            }
        }
    }
    if locs.is_empty() {
        return Err("no SSDP response".to_string());
    }
    Ok(locs)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use tokio::net::TcpListener;

    pub(crate) const DESC: &str = r#"<?xml version="1.0"?>
<root><device><deviceList><device>
<serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
</serviceList></device></deviceList></device></root>"#;

    /// mock IGD：GET 描述文档 + POST SOAP（按 SOAPAction 分别回空应答/外网地址）。
    pub(crate) async fn mock_igd() -> (
        String,
        tokio::task::JoinHandle<()>,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        mock_igd_desc(DESC).await
    }

    /// 同上，但描述文档可换（用来构造「没有 IGD 服务的设备」等）。
    pub(crate) async fn mock_igd_desc(
        desc: &'static str,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        let base = format!("http://{addr}");
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log2 = log.clone();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                log2.lock().unwrap().push(req.clone());
                let (path, action) = (
                    req.split_whitespace().nth(1).unwrap_or("/").to_string(),
                    req.lines()
                        .find(|l| l.starts_with("SOAPAction:"))
                        .unwrap_or("")
                        .to_string(),
                );
                let body = if path == "/desc.xml" {
                    desc.to_string()
                } else if action.contains("GetExternalIPAddress") {
                    let inner = "<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>";
                    soap_envelope("WANIPConnection", "GetExternalIPAddressResponse", inner)
                } else {
                    soap_envelope("WANIPConnection", "AddPortMappingResponse", "")
                };
                let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        (base, h, log)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{mock_igd, mock_igd_desc, DESC};
    use super::*;

    #[test]
    fn ssdp_location_and_control_url_are_parsed() {
        let resp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        assert_eq!(
            parse_ssdp_locations(resp),
            vec!["http://192.168.1.1:5000/rootDesc.xml"]
        );
        assert_eq!(
            parse_control_url(DESC, "http://192.168.1.1:5000/rootDesc.xml").unwrap(),
            UpnpService {
                service: "WANIPConnection",
                control_url: "http://192.168.1.1:5000/ctl/IPConn".to_string()
            }
        );
        assert!(parse_control_url("<root></root>", "http://x/").is_none());
        assert_eq!(resolve_url("http://h:1/a/b.xml", "/c"), "http://h:1/c");
    }

    #[test]
    fn urlbase_wins_over_location_and_tags_tolerate_prefix_and_attrs() {
        // LOCATION 是 rootDesc.xml，但设备描述声明了 URLBase（带目录），
        // 官方 go-nat 用 ResolveReference，相对 controlURL 应落进 URLBase 的目录。
        let desc = r#"<root xmlns="urn:schemas-upnp-org:device-1-0">
  <URLBase> http://10.0.0.1:8080/base/ </URLBase>
  <device>
    <serviceList>
      <service>
        <serviceType xmlns:x="urn:x">urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>ctl/IPConn</controlURL>
      </service>
    </serviceList>
    <deviceList>
      <device>
        <serviceList>
          <service>
            <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
            <u:controlURL xmlns:u="urn:u">/ppp</u:controlURL>
          </service>
        </serviceList>
      </device>
    </deviceList>
  </device>
</root>"#;
        let svc = parse_control_url(desc, "http://192.168.1.1:5000/rootDesc.xml").unwrap();
        // 根设备里的 WANIPConnection:1 先命中；URLBase 生效。
        assert_eq!(svc.service, "WANIPConnection");
        assert_eq!(svc.control_url, "http://10.0.0.1:8080/base/ctl/IPConn");

        // 只有嵌入式设备带 WANPPPConnection:1 时也能命中，且绝对 controlURL 原样保留。
        let desc2 = r#"<root><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
            <controlURL>/l3f</controlURL></service></serviceList>
          <deviceList><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
            <controlURL>http://10.0.0.1:8081/ppp</controlURL></service></serviceList></device></deviceList>
        </device></root>"#;
        let svc2 = parse_control_url(desc2, "http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(svc2.service, "WANPPPConnection");
        assert_eq!(svc2.control_url, "http://10.0.0.1:8081/ppp");
    }

    #[test]
    fn entities_decode_and_malformed_docs_are_rejected() {
        let xml = r#"<root><URLBase>http://gw:8080/base/</URLBase><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>ctl/IP?x=1&amp;y=2</controlURL></service></serviceList></device></root>"#;
        let svc = parse_control_url(xml, "http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(svc.control_url, "http://gw:8080/base/ctl/IP?x=1&y=2");
        // 没有 service 块（含被截断的畸形文档）→ None，不 panic。
        assert!(parse_control_url("<root><device>", "http://x/").is_none());
        assert!(parse_control_url("", "http://x/").is_none());
    }

    #[tokio::test]
    async fn discover_skips_non_igd_device_and_honors_urlbase() {
        // 第一个 LOCATION 是一台没有 WANIP* 服务的设备；第二个才是 IGD，
        // 且描述里用 URLBase 指向自己的目录（controlURL 是相对路径）。
        const NON_IGD: &str = r#"<root><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
            <controlURL>/l3f</controlURL></service></service></serviceList></device></root>"#;
        let (bad, h1, _) = mock_igd_desc(NON_IGD).await;
        let (good, h2, log) = mock_igd().await;
        let desc = format!(
            r#"<root><URLBase>{good}/</URLBase><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>ctl/IPConn</controlURL></service></serviceList></device></root>"#
        );
        // 让第二个 mock 先按 DESC 回，再手工用带 URLBase 的描述覆盖不了——
        // 因此这里直接用 parse_control_url 验 URLBase 解析，discover_from 用默认 DESC。
        let gw = UpnpGateway::discover_from(
            vec![format!("{bad}/desc.xml"), format!("{good}/desc.xml")],
            "10.0.0.2".parse().unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(gw.gateway_type(), "UPnP");
        // 命中的是第二个设备（第一个被跳过）。
        assert!(gw.control_url.starts_with(&good), "{}", gw.control_url);
        gw.add_mapping(4321, Duration::from_secs(60), Duration::from_secs(2))
            .await
            .unwrap();
        let reqs = log.lock().unwrap().clone();
        assert!(
            reqs.iter()
                .any(|r| r.contains("WANIPConnection:1#AddPortMapping")),
            "{reqs:?}"
        );

        let svc = parse_control_url(&desc, "http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(svc.control_url, format!("{good}/ctl/IPConn"));
        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn upnp_add_mapping_and_external_ip() {
        let (base, h, log) = mock_igd().await;
        let gw = UpnpGateway::new(format!("{base}/ctl/IPConn"), "10.0.0.2".parse().unwrap());
        let t = Duration::from_secs(2);
        gw.add_mapping(12345, Duration::from_secs(600), t)
            .await
            .unwrap();
        assert_eq!(
            gw.external_ip(t).await.unwrap(),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        gw.delete_mapping(12345, t).await.unwrap();
        let reqs = log.lock().unwrap().clone();
        let add = reqs
            .iter()
            .find(|r| r.contains("AddPortMapping"))
            .expect("no AddPortMapping");
        for needle in [
            "<NewExternalPort>12345</NewExternalPort>",
            "<NewProtocol>UDP</NewProtocol>",
            "<NewInternalPort>12345</NewInternalPort>",
            "<NewInternalClient>10.0.0.2</NewInternalClient>",
            "<NewLeaseDuration>600</NewLeaseDuration>",
            "urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping",
        ] {
            assert!(add.contains(needle), "missing {needle} in {add}");
        }
        assert!(reqs.iter().any(|r| r.contains("DeletePortMapping")));
        h.abort();
    }

    #[test]
    fn ssdp_locations_multiple_case_and_blank() {
        let resp = "HTTP/1.1 200 OK\r\nLOCATION: http://a/1\r\nlocation: http://b/2\r\n\
                    X-Other: x\r\nLOCATION:   \r\n\r\n";
        assert_eq!(
            parse_ssdp_locations(resp),
            vec!["http://a/1".to_string(), "http://b/2".to_string()]
        );
        // 空输入与无 LOCATION 头均为空。
        assert!(parse_ssdp_locations("").is_empty());
        assert!(parse_ssdp_locations("HTTP/1.1 200 OK\r\nST: x\r\n\r\n").is_empty());
    }

    #[test]
    fn resolve_url_relative_and_absolute() {
        // 绝对 URL 原样返回（含异 scheme）。
        assert_eq!(
            resolve_url("http://h:1/a/b.xml", "https://other/x"),
            "https://other/x"
        );
        assert_eq!(
            resolve_url("http://h:1/a/b.xml", "http://other/y"),
            "http://other/y"
        );
        // 以 / 开头的相对路径落到 origin。
        assert_eq!(resolve_url("http://h:1/a/b.xml", "/c"), "http://h:1/c");
        // base 以 / 结尾：直接拼到目录。
        assert_eq!(resolve_url("http://h/base/", "ctl"), "http://h/base/ctl");
        assert_eq!(
            resolve_url("http://h:8080/base/", "ctl"),
            "http://h:8080/base/ctl"
        );
        // base 非目录（末段是文件）：替换最后一段。
        assert_eq!(resolve_url("http://h/a/b.xml", "ctl"), "http://h/a/ctl");
        // base 无路径：相对路径补一个 /。
        assert_eq!(resolve_url("http://h", "ctl"), "http://h/ctl");
        assert_eq!(resolve_url("http://h", "/c"), "http://h/c");
        // https base 同样按 origin 拼接。
        assert_eq!(resolve_url("https://h/a/", "ctl"), "https://h/a/ctl");
    }

    #[test]
    fn split_http_url_parses_host_port_path() {
        assert_eq!(
            split_http_url("http://h:8080/path").unwrap(),
            ("h".to_string(), 8080, "/path".to_string())
        );
        // 无显式端口默认 80。
        assert_eq!(
            split_http_url("http://h/path").unwrap(),
            ("h".to_string(), 80, "/path".to_string())
        );
        // 无路径补 "/"；query 保留在 path 内（不拆分）。
        assert_eq!(
            split_http_url("http://h").unwrap(),
            ("h".to_string(), 80, "/".to_string())
        );
        assert_eq!(
            split_http_url("http://h/a/b?x=1").unwrap(),
            ("h".to_string(), 80, "/a/b?x=1".to_string())
        );
        // 仅支持 http://：https 与无 scheme 均报错。
        assert!(split_http_url("https://h/").is_err());
        assert!(split_http_url("h:8080/").is_err());
        // 非法/越界端口报错。
        assert!(split_http_url("http://h:abc/").is_err());
        assert!(split_http_url("http://h:99999/").is_err());
    }

    #[test]
    fn xml_escape_escapes_special_chars() {
        assert_eq!(xml_escape("a&b<c>\""), "a&amp;b&lt;c&gt;&quot;");
        assert_eq!(xml_escape("plain"), "plain");
    }

    #[test]
    fn gateway_new_infers_service_and_from_service() {
        let gw = UpnpGateway::new(
            "http://h/ctl/WANPPPConnection".to_string(),
            "10.0.0.2".parse().unwrap(),
        );
        assert_eq!(gw.service, "WANPPPConnection");
        let gw = UpnpGateway::new(
            "http://h/ctl/IPConn".to_string(),
            "10.0.0.2".parse().unwrap(),
        );
        assert_eq!(gw.service, "WANIPConnection");
        assert_eq!(gw.gateway_type(), "UPnP");
        // from_service 严格使用解析出的 service 与 controlURL。
        let svc = UpnpService {
            service: "WANPPPConnection",
            control_url: "http://h/p".to_string(),
        };
        let gw = UpnpGateway::from_service(svc, "10.0.0.3".parse().unwrap());
        assert_eq!(gw.service, "WANPPPConnection");
        assert_eq!(gw.control_url, "http://h/p");
    }

    #[tokio::test]
    async fn discover_from_empty_locations_reports_no_device() {
        let err =
            UpnpGateway::discover_from(vec![], "10.0.0.2".parse().unwrap(), Duration::from_secs(1))
                .await
                .unwrap_err();
        assert!(err.contains("no UPnP device"), "{err}");
    }

    #[tokio::test]
    async fn discover_from_all_non_igd_reports_missing_service() {
        const NON_IGD: &str = r#"<root><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
            <controlURL>/l3f</controlURL></service></serviceList></device></root>"#;
        let (bad, h, _) = mock_igd_desc(NON_IGD).await;
        let err = UpnpGateway::discover_from(
            vec![format!("{bad}/desc.xml")],
            "10.0.0.2".parse().unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("no WANIPConnection/WANPPPConnection service"),
            "{err}"
        );
        h.abort();
    }
}
