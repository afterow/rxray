//! 官方 `libp2p/go-nat` 的 UPnP-IGD 分支：SSDP 找网关 → 读设备描述拿
//! `WANIPConnection`/`WANPPPConnection` 的 controlURL → SOAP 建端口映射。
//!
//! 与 go-nat 的差异（见 KNOWN-DIFF #39）：只取 SSDP 应答里的第一个可用 LOCATION、
//! 不重试多个设备；SOAP 报文用最小 XML 拼接/扫描，不做完整 DOM。

use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub const SSDP_ADDR: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(239, 255, 255, 250), 1900);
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

fn tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    Some(xml[s..e].trim())
}

/// 设备描述里的 `WANIPConnection:1`（或 `WANPPPConnection:1`）服务的 controlURL。
/// 返回已按 `URLBase` 解析过的绝对 URL。
pub fn parse_control_url(xml: &str, base: &str) -> Option<String> {
    for svc in ["WANIPConnection", "WANPPPConnection"] {
        for block in service_blocks(xml) {
            let st = tag_text(block, "serviceType").unwrap_or("");
            if !st.contains(&format!("urn:schemas-upnp-org:service:{svc}:1")) {
                continue;
            }
            let ctl = tag_text(block, "controlURL")?;
            return Some(resolve_url(base, ctl));
        }
    }
    None
}

fn service_blocks(xml: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find("<service>") {
        let after = &rest[s..];
        let Some(e) = after.find("</service>") else { break };
        out.push(&after[..e]);
        rest = &after[e + "</service>".len()..];
    }
    out
}

/// 相对 controlURL 拼到设备描述的 URLBase/origin 上。
pub fn resolve_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let origin = match base[scheme_end..].find('/') {
        Some(i) => &base[..scheme_end + i],
        None => base,
    };
    if path.starts_with('/') {
        format!("{origin}{path}")
    } else {
        format!("{origin}/{path}")
    }
}

/// `http://host[:port]/path` → (host, port, path)。
fn split_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| format!("unsupported url: {url}"))?;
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
        let mut s = TcpStream::connect((host.as_str(), port)).await.map_err(|e| e.to_string())?;
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        req.push_str(body);
        s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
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
    v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// UPnP 网关：controlURL + 本机内网地址（`NewInternalClient` 要用）。
#[derive(Clone, Debug)]
pub struct UpnpGateway {
    control_url: String,
    internal_ip: IpAddr,
}

impl UpnpGateway {
    pub fn new(control_url: String, internal_ip: IpAddr) -> Self {
        Self { control_url, internal_ip }
    }

    pub fn gateway_type(&self) -> &'static str {
        "UPnP"
    }

    /// SSDP M-SEARCH → 取第一个 LOCATION → 拉设备描述 → 解析 controlURL。
    pub async fn discover(internal_ip: IpAddr, timeout: Duration) -> Result<Self, String> {
        let locations = ssdp_locations(timeout).await?;
        let mut last = String::from("no UPnP device");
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
            if let Some(ctl) = parse_control_url(&desc, &loc) {
                return Ok(Self::new(ctl, internal_ip));
            }
            last = "no WANIPConnection/WANPPPConnection service".to_string();
        }
        Err(last)
    }

    async fn soap(&self, service: &str, action: &str, inner: &str, timeout: Duration) -> Result<String, String> {
        let body = soap_envelope(service, action, inner);
        let soap_action = format!("\"urn:schemas-upnp-org:service:{service}:1#{action}\"");
        let (code, text) = http_request(
            &self.control_url,
            "POST",
            &[("Content-Type", "text/xml; charset=\"utf-8\""), ("SOAPAction", &soap_action)],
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
        let service = if self.control_url.contains("WANPPPConnection") { "WANPPPConnection" } else { "WANIPConnection" };
        let inner = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{internal_port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{lease}</NewLeaseDuration>",
            self.internal_ip,
            xml_escape(DESCRIPTION)
        );
        self.soap(service, "AddPortMapping", &inner, timeout).await.map(|_| ())
    }

    /// 外网 IPv4（`GetExternalIPAddress` 的 `NewExternalIPAddress`）。
    pub async fn external_ip(&self, timeout: Duration) -> Result<IpAddr, String> {
        let service = if self.control_url.contains("WANPPPConnection") { "WANPPPConnection" } else { "WANIPConnection" };
        let text = self.soap(service, "GetExternalIPAddress", "", timeout).await?;
        let v = tag_text(&text, "NewExternalIPAddress")
            .ok_or_else(|| "UPnP GetExternalIPAddress: no NewExternalIPAddress".to_string())?;
        v.parse::<IpAddr>().map_err(|_| format!("UPnP GetExternalIPAddress: bad address {v}"))
    }

    /// `DeletePortMapping`（best-effort）。
    pub async fn delete_mapping(&self, internal_port: u16, timeout: Duration) -> Result<(), String> {
        let service = if self.control_url.contains("WANPPPConnection") { "WANPPPConnection" } else { "WANIPConnection" };
        let inner = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{internal_port}</NewExternalPort><NewProtocol>UDP</NewProtocol>"
        );
        self.soap(service, "DeletePortMapping", &inner, timeout).await.map(|_| ())
    }
}

/// SSDP M-SEARCH（ST=IGD），收集首个超时窗口内的全部应答 LOCATION。
async fn ssdp_locations(timeout: Duration) -> Result<Vec<String>, String> {
    let sock = UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).await.map_err(|e| e.to_string())?;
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
            sock.send_to(msg.as_bytes(), SocketAddr::V4(SSDP_ADDR)).await.map_err(|e| e.to_string())?;
            next_send = now + interval;
            interval = (interval * 2).min(Duration::from_secs(2));
        }
        let wait = (next_send - now).max(Duration::from_millis(50)).min(deadline - now);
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
pub(crate) async fn mock_igd() -> (String, tokio::task::JoinHandle<()>, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let base = format!("http://{addr}");
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log2 = log.clone();
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            log2.lock().unwrap().push(req.clone());
            let (path, action) = (req.split_whitespace().nth(1).unwrap_or("/").to_string(), req
                .lines()
                .find(|l| l.starts_with("SOAPAction:"))
                .unwrap_or("")
                .to_string());
            let body = if path == "/desc.xml" {
                DESC.replace("/ctl/IPConn", "/ctl/IPConn")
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
    use super::test_support::{mock_igd, DESC};
    use super::*;

    #[test]
    fn ssdp_location_and_control_url_are_parsed() {
        let resp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        assert_eq!(parse_ssdp_locations(resp), vec!["http://192.168.1.1:5000/rootDesc.xml"]);
        assert_eq!(
            parse_control_url(DESC, "http://192.168.1.1:5000/rootDesc.xml").unwrap(),
            "http://192.168.1.1:5000/ctl/IPConn"
        );
        assert!(parse_control_url("<root></root>", "http://x/").is_none());
        assert_eq!(resolve_url("http://h:1/a/b.xml", "/c"), "http://h:1/c");
    }

    #[tokio::test]
    async fn upnp_add_mapping_and_external_ip() {
        let (base, h, log) = mock_igd().await;
        let gw = UpnpGateway::new(format!("{base}/ctl/IPConn"), "10.0.0.2".parse().unwrap());
        let t = Duration::from_secs(2);
        gw.add_mapping(12345, Duration::from_secs(600), t).await.unwrap();
        assert_eq!(gw.external_ip(t).await.unwrap(), "203.0.113.9".parse::<IpAddr>().unwrap());
        gw.delete_mapping(12345, t).await.unwrap();
        let reqs = log.lock().unwrap().clone();
        let add = reqs.iter().find(|r| r.contains("AddPortMapping")).expect("no AddPortMapping");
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
}
