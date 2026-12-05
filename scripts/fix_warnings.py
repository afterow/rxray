#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""清掉剩余的 warning：真实修复 + 少量针对性的 allow。"""
import re

def edit(path, old, new, count=1):
    s = open(path, encoding='utf-8').read()
    assert old in s, f"{path}: 未找到片段 {old[:60]!r}"
    s = s.replace(old, new, count)
    open(path, 'w', encoding='utf-8').write(s)

def insert_allow(path, needle, reason):
    """在某个条目上方插入 #[allow(dead_code)]。"""
    lines = open(path, encoding='utf-8').read().split('\n')
    for i, l in enumerate(lines):
        if l.strip() == needle:
            indent = l[:len(l) - len(l.lstrip())]
            lines.insert(i, f"{indent}// {reason}")
            lines.insert(i + 1, f"{indent}#[allow(dead_code)]")
            break
    else:
        raise AssertionError(f"{path}: 未找到 {needle}")
    open(path, 'w', encoding='utf-8').write('\n'.join(lines))

# 1. h3_qpack：去掉未启用 feature 的 tracing 分支
edit('src/transport/h3_qpack/decoder.rs',
     '#[cfg(feature = "tracing")]\nuse tracing::trace;\n\n', '')
s = open('src/transport/h3_qpack/decoder.rs', encoding='utf-8').read()
s = re.sub(r'[ \t]*#\[cfg\(feature = "tracing"\)\]\n[ \t]*trace!\("instruction \{:\?\}", instruction\);\n\n?', '', s)
open('src/transport/h3_qpack/decoder.rs', 'w', encoding='utf-8').write(s)

# 2. masque_netstack：smoltcp 的 feature 名在本仓未声明，直接无条件执行
edit('src/transport/masque_netstack.rs',
     '        #[cfg(feature = "proto-ipv4")]\n        {\n            caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;\n        }\n'
     '        #[cfg(feature = "proto-ipv6")]\n        {\n            caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;\n        }\n',
     '        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;\n'
     '        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;\n')

# 3. sockopt：AsyncFd::new 已废弃，改用 TcpStream::try_io 等待 connect 完成
edit('src/net/sockopt.rs',
     """        let std_stream: std::net::TcpStream = sock.into();
        let afd = tokio::io::unix::AsyncFd::new(std_stream)?;
        loop {
            let mut guard = afd.writable().await?;
            let r = guard.try_io(|inner| {
                if let Some(e) = socket2::SockRef::from(inner.get_ref()).take_error()? {
                    return Err(e);
                }
                Ok(())
            });
            match r {
                Ok(Ok(())) => break,
                Ok(Err(e)) => return Err(e),
                Err(_) => continue,
            }
        }
        let std_stream = afd.into_inner();
        let stream = TcpStream::from_std(std_stream)?;
""",
     """        let mut stream = TcpStream::from_std(std::net::TcpStream::from(sock))?;
        // 等连接完成：可写即表示 SYN 有结果，再用 SO_ERROR 判定成败。
        loop {
            stream.writable().await?;
            match stream.try_io(tokio::io::Interest::WRITABLE, || {
                if let Some(e) = socket2::SockRef::from(&stream).take_error()? {
                    return Err(e);
                }
                Ok(())
            }) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
""")
edit('src/net/sockopt.rs',
     """        let mut stream = TcpStream::from_std(std::net::TcpStream::from(sock))?;""",
     """        let mut stream = TcpStream::from_std(std::net::TcpStream::from(sock))?;""")

# 4. observatory：https 分支统一提前返回，去掉不可达赋值
edit('src/app/observatory.rs',
     """        stream = match connector.connect(server_name, stream).await {
            Ok(s) => return observatory_https_after_tls(s, &path, &host).await,
            Err(e) => return Err(observatory_tls_err_text(&e)),
        };
    }""",
     """        let tls_stream = match connector.connect(server_name, stream).await {
            Ok(s) => s,
            Err(e) => return Err(observatory_tls_err_text(&e)),
        };
        return observatory_https_after_tls(tls_stream, &path, &host).await;
    }""")

# 5. 未使用的 import
edit('src/proto/vmess_stream.rs',
     'use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};',
     'use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};')
edit('src/proto/ss2022_udp.rs',
     'use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};',
     'use aes::cipher::{BlockDecrypt, BlockEncrypt};')
edit('src/transport/tls13.rs',
     '                    use rustls::client::danger::ServerCertVerifier as _;\n', '')
edit('src/net/sniff.rs',
     '    use aes::cipher::{BlockEncrypt, KeyInit};',
     '    use aes::cipher::BlockEncrypt;')

# 6. h3_min：headers 先声明后赋值
s = open('src/transport/h3_min.rs', encoding='utf-8').read()
assert s.count('    let mut headers = Vec::new();') == 2
s = s.replace('    let mut headers = Vec::new();', '    let headers: Vec<(String, String)>;')
open('src/transport/h3_min.rs', 'w', encoding='utf-8').write(s)

# 7. hysteria_server：keep_alive 只在 break 前赋值
edit('src/proto/hysteria_server.rs',
     '    let mut keep_alive = false;\n    loop {\n        raw.clear();',
     '    let keep_alive: bool;\n    loop {\n        raw.clear();')

# 8. confpb：两处「先给初值再覆盖」
edit('src/conf/confpb.rs',
     '    let mut req_headers: Vec<Value> = Vec::new();\n    let ua = chrome_user_agent(version);\n    let uach = chrome_ua_ch(version);\n    req_headers = vec![',
     '    let ua = chrome_user_agent(version);\n    let uach = chrome_ua_ch(version);\n    let mut req_headers = vec![')
edit('src/conf/confpb.rs',
     '    let mut key = String::new();\n    match item {',
     '    let key: String;\n    match item {')

# 9. xdns/doh：该分支直接返回 false，complete 的赋值没有读者
edit('src/net/xdns/doh.rs',
     '            if n == 0 {\n                complete = true;\n                break;\n            }',
     '            if n == 0 {\n                break;\n            }')

# 10. xdns/socket：payload 各分支都会赋值
edit('src/net/xdns/socket.rs',
     '        let mut payload: Vec<u8> = Vec::new();\n        if p.is_empty() {',
     '        let payload: Vec<u8>;\n        if p.is_empty() {')

# 11. ss2022_udp：send 的 Result 显式忽略
s = open('src/proto/ss2022_udp.rs', encoding='utf-8').read()
s = s.replace('                            tx.send(payload.clone());',
              '                            let _ = tx.send(payload.clone());')
s = s.replace('                            tx.send(payload.clone());\n                            fwd.insert',
              '                            let _ = tx.send(payload.clone());\n                            fwd.insert')
s = s.replace('                            tx.send(payload.clone());',
              '                            let _ = tx.send(payload.clone());')
open('src/proto/ss2022_udp.rs', 'w', encoding='utf-8').write(s)

# 12. jsonspan：Go 风格的大小写影子变量改成正常命名
edit('src/conf/jsonspan.rs', '    let Settings = settings;\n', '')
s = open('src/conf/jsonspan.rs', encoding='utf-8').read()
s = s.replace('&Settings.kind', '&settings.kind').replace('Settings.', 'settings.')
open('src/conf/jsonspan.rs', 'w', encoding='utf-8').write(s)

# 13. app/ 里的死代码：逐个标注理由，保留 lint 在别处生效
insert_allow('src/app/stream.rs', 'Mux(tokio::net::TcpStream),', 'UDP/mux 传输分支尚未接线，保留枚举位。')
insert_allow('src/app/log.rs', 'fn deprecated_feature(source: &str, target: &str) {', '旧名包装，保留给尚未迁移的调用方。')
insert_allow('src/app/loader.rs', 'fn load_checked(path: &str) -> Result<Config, String> {', '单文件入口，批量路径用 load_checked_paths。')
insert_allow('src/app/dispatch.rs', 'fn log_outbound_failure(pkg: Option<&\'static str>, e: &std::io::Error) {', '无 sid 版本，当前调用点都带 sid。')
insert_allow('src/app/checks.rs', 'fn warp_b64_pos(s: &str) -> usize {', '报错定位辅助，只在错误分支用到。')
print('patched')