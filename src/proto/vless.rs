use std::io;
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// atyp + address only — the version and the port are written by the caller,
/// because the wire order is `cmd, port, atyp+address`.
fn encode_addr(host: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        out.push(3);
        out.extend_from_slice(&v6.octets());
    } else {
        out.push(2);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out
}

/// VLESS mux request: version 0 + uuid + empty addons + command 3, no address.
pub async fn write_mux_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(24);
    header.push(0u8);
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0),
    }
    header.push(3); // command: mux
    w.write_all(&header).await?;
    w.flush().await
}

pub async fn write_udp_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(64);
    header.push(0u8);
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0),
    }
    header.push(2); // command: udp
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&encode_addr(host));
    w.write_all(&header).await?;
    w.flush().await
}

pub async fn write_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(64);
    header.push(0u8); // version: VLESS request/response version is 0
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            // protobuf Addons: field 1 (flow, string) = 0x0a <len> <value>
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0), // addon length
    }
    header.push(1); // command: tcp
                    // VLESS wire order is: cmd, port(u16), then atyp+address.
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&encode_addr(host));
    w.write_all(&header).await?;
    w.flush().await
}

/// VLESS 反向代理请求：命令 4（rvs），与 mux 一样不带 port/地址。
///
/// 官方 `proxy/vless/encoding` 把目标固定成 `v1.rvs.cool:0`，wire 上只留
/// `版本 + uuid + addons + 命令`。
pub async fn write_rvs_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(24);
    header.push(0u8);
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0),
    }
    header.push(4); // command: rvs
    w.write_all(&header).await?;
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: [u8; 16] = [0x11u8; 16];

    /// 拼出 `version + uuid + addons` 前缀（addons 长度 0 或 flow protobuf）。
    fn prefix(flow: Option<&str>) -> Vec<u8> {
        let mut p = vec![0u8];
        p.extend_from_slice(&UUID);
        match flow {
            Some(f) => {
                p.push((2 + f.len()) as u8);
                p.push(0x0a);
                p.push(f.len() as u8);
                p.extend_from_slice(f.as_bytes());
            }
            None => p.push(0),
        }
        p
    }

    // ---------- encode_addr：VLESS atyp 编号（1=IPv4, 2=域名, 3=IPv6） ----------

    #[test]
    fn encode_addr_ipv4_atyp_1() {
        assert_eq!(encode_addr("1.2.3.4"), vec![1, 1, 2, 3, 4]);
    }

    #[test]
    fn encode_addr_ipv6_atyp_3() {
        let out = encode_addr("2001:db8::1");
        assert_eq!(out[0], 3);
        assert_eq!(out.len(), 17);
        assert_eq!(
            &out[1..17],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        );
    }

    #[test]
    fn encode_addr_domain_atyp_2() {
        let out = encode_addr("example.com");
        assert_eq!(out[0], 2);
        assert_eq!(out[1], 11);
        assert_eq!(&out[2..], b"example.com");
    }

    #[test]
    fn encode_addr_non_ip_literal_goes_domain_branch() {
        // localhost 不是 IP 字面量，按域名 atyp=2 原样写入，不做 DNS 解析。
        let out = encode_addr("localhost");
        assert_eq!(out[0], 2);
        assert_eq!(&out[2..], b"localhost");
    }

    #[test]
    fn encode_addr_ipv4_mapped_ipv6_uses_ipv6_branch() {
        // `::ffff:1.2.3.4` 是合法 IPv6 字面量，走 atyp=3 + 16 字节（不做映射归一）。
        let out = encode_addr("::ffff:1.2.3.4");
        assert_eq!(out[0], 3);
        assert_eq!(out.len(), 17);
    }

    // ---------- write_request（TCP，cmd=1） ----------

    #[tokio::test]
    async fn write_tcp_request_no_flow_bytes() {
        let mut buf = Vec::new();
        write_request(&mut buf, &UUID, None, "1.2.3.4", 443)
            .await
            .unwrap();

        let mut want = prefix(None);
        want.push(1); // cmd tcp
        want.extend_from_slice(&443u16.to_be_bytes());
        want.extend_from_slice(&encode_addr("1.2.3.4"));
        assert_eq!(buf, want);
        // 1(ver)+16(uuid)+1(addonlen)+1(cmd)+2(port)+5(addr) = 26
        assert_eq!(buf.len(), 26);
    }

    #[tokio::test]
    async fn write_tcp_request_with_flow_addon() {
        let flow = "xtls-rprx-vision";
        let mut buf = Vec::new();
        write_request(&mut buf, &UUID, Some(flow), "example.com", 443)
            .await
            .unwrap();

        let mut want = prefix(Some(flow));
        want.push(1);
        want.extend_from_slice(&443u16.to_be_bytes());
        want.extend_from_slice(&encode_addr("example.com"));
        assert_eq!(buf, want);
        // addon 段：长度字节 + 0x0a + flow 长度 + flow 内容。
        let addon_len = (2 + flow.len()) as u8;
        assert_eq!(buf[17], addon_len); // version(1)+uuid(16) 之后
        assert_eq!(buf[18], 0x0a);
        assert_eq!(buf[19], flow.len() as u8);
        assert_eq!(&buf[20..20 + flow.len()], flow.as_bytes());
        // addon 之后紧跟 cmd=1。
        assert_eq!(buf[20 + flow.len()], 1);
    }

    // ---------- write_udp_request（cmd=2） ----------

    #[tokio::test]
    async fn write_udp_request_bytes() {
        let mut buf = Vec::new();
        write_udp_request(&mut buf, &UUID, None, "8.8.8.8", 53)
            .await
            .unwrap();

        let mut want = prefix(None);
        want.push(2); // cmd udp
        want.extend_from_slice(&53u16.to_be_bytes());
        want.extend_from_slice(&encode_addr("8.8.8.8"));
        assert_eq!(buf, want);
        assert_eq!(buf[18], 2); // version+uuid+addonlen 之后是 cmd
    }

    // ---------- write_mux_request（cmd=3，无 port/addr） ----------

    #[tokio::test]
    async fn write_mux_request_no_flow() {
        let mut buf = Vec::new();
        write_mux_request(&mut buf, &UUID, None).await.unwrap();
        let mut want = prefix(None);
        want.push(3); // cmd mux
        assert_eq!(buf, want);
        assert_eq!(buf.len(), 19); // 1+16+1+1
    }

    #[tokio::test]
    async fn write_mux_request_with_flow() {
        let flow = "xtls-rprx-vision";
        let mut buf = Vec::new();
        write_mux_request(&mut buf, &UUID, Some(flow))
            .await
            .unwrap();
        let mut want = prefix(Some(flow));
        want.push(3);
        assert_eq!(buf, want);
        // 末尾就是 cmd=3，没有 port/地址。
        assert_eq!(*buf.last().unwrap(), 3);
    }

    // ---------- write_rvs_request（cmd=4，无 port/addr） ----------

    #[tokio::test]
    async fn write_rvs_request_no_flow() {
        let mut buf = Vec::new();
        write_rvs_request(&mut buf, &UUID, None).await.unwrap();
        let mut want = prefix(None);
        want.push(4); // cmd rvs
        assert_eq!(buf, want);
        assert_eq!(buf.len(), 19);
    }

    #[tokio::test]
    async fn write_rvs_request_with_flow() {
        let flow = "xtls-rprx-vision";
        let mut buf = Vec::new();
        write_rvs_request(&mut buf, &UUID, Some(flow))
            .await
            .unwrap();
        let mut want = prefix(Some(flow));
        want.push(4);
        assert_eq!(buf, want);
        assert_eq!(*buf.last().unwrap(), 4);
    }
}
