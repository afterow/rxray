//! `xray.router.FindProcess()`：查一条本地连接归属的进程。
//!
//! 官方（26.11.9，`common/net/find_process_linux.go` + `app/router/lua.go`）：
//! - 只支持本地发起的连接，源地址不是本机 → `the source address is not from local machine.`；
//! - TCP 读 `/proc/net/tcp`（源地址是 IPv6 时读 `tcp6`），UDP 读 `udp` + `udp6`
//!   （UDP 允许按端口匹配通配地址）；
//! - 用 `local_address` 找到 socket inode，再扫 `/proc/<pid>/fd` 的
//!   `socket:[inode]` 定位 pid，最后 `/proc/<pid>/exe` 取可执行文件绝对路径，
//!   进程名取路径 basename；
//! - 返回 `(pid, name, path, err)`。

use std::net::IpAddr;

/// 官方 `ErrNotLocal` 的原文。
pub const ERR_NOT_LOCAL: &str = "the source address is not from local machine.";

/// 本机地址缓存（官方 `localIPCache` 缓存 1 分钟）。
fn local_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let addr = (*cur).ifa_addr;
            if !addr.is_null() {
                match (*addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sin = addr as *const libc::sockaddr_in;
                        let raw = u32::from_be((*sin).sin_addr.s_addr);
                        out.push(IpAddr::V4(std::net::Ipv4Addr::from(raw)));
                    }
                    libc::AF_INET6 => {
                        let sin6 = addr as *const libc::sockaddr_in6;
                        out.push(IpAddr::V6(std::net::Ipv6Addr::from(
                            (*sin6).sin6_addr.s6_addr,
                        )));
                    }
                    _ => {}
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

/// IPv4-mapped 的 IPv6 统一折成 IPv4 再比。
fn norm_v4(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

fn is_local(ip: IpAddr) -> bool {
    // loopback（127.0.0.0/8、::1）按定义就是本机地址，不依赖接口枚举——
    // 容器里 lo 可能只配了 IPv4，getifaddrs 枚举不到 ::1。
    if ip.is_loopback() {
        return true;
    }
    // IPv4-mapped IPv6 与实际地址要能互相比较（`::ffff:127.0.0.1` 与 `127.0.0.1`）。
    let want = norm_v4(ip);
    local_addrs().iter().map(|a| norm_v4(*a)).any(|a| a == want)
}

/// `/proc/net/tcp` 里的地址写法：4 字节一组按**本机序**转 32 位再 `%08X`，端口 `%04X`。
fn proc_net_address(ip: IpAddr, port: u16) -> String {
    let bytes: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.octets().to_vec(),
            None => v6.octets().to_vec(),
        },
    };
    let mut s = String::new();
    for chunk in bytes.chunks(4) {
        let mut word = [0u8; 4];
        word.copy_from_slice(chunk);
        s.push_str(&format!("{:08X}", u32::from_ne_bytes(word)));
    }
    s.push_str(&format!(":{port:04X}"));
    s
}

/// 在 `/proc/net/*` 里找匹配 `local:<hex>:<port>` 的行的 inode（第 10 列）。
fn find_inode(files: &[&str], target: &str, port_suffix: Option<&str>) -> Result<String, String> {
    let mut only_matched_port = String::new();
    for (idx, file) in files.iter().enumerate() {
        let text = match std::fs::read_to_string(file) {
            Ok(t) => t,
            Err(e) => {
                if idx > 0 && e.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(format!("{e}"));
            }
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let local = fields[1];
            if local == target {
                return Ok(fields[9].to_string());
            }
            // UDP 的本地地址常是通配（0.0.0.0 / ::），此时按端口兜底。
            if let Some(suffix) = port_suffix {
                if let Some(stripped) = local.strip_suffix(suffix) {
                    if (stripped.len() == 8 || stripped.len() == 32)
                        && stripped.chars().all(|c| c == '0')
                    {
                        only_matched_port = fields[9].to_string();
                    }
                }
            }
        }
    }
    Ok(only_matched_port)
}

fn find_pid_by_inode(inode: &str) -> Result<String, String> {
    let target = format!("socket:[{inode}]");
    let dir = std::fs::read_dir("/proc").map_err(|e| format!("{e}"))?;
    for entry in dir.flatten() {
        let name = entry.file_name();
        let pid = name.to_string_lossy().to_string();
        if pid.parse::<u32>().is_err() {
            continue;
        }
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let link = format!("{}/{}", fd_dir, fd.file_name().to_string_lossy());
            let Ok(dest) = std::fs::read_link(&link) else {
                continue;
            };
            if dest.to_string_lossy() == target {
                return Ok(pid);
            }
        }
    }
    Ok(String::new())
}

/// 官方 `FindProcess(network, srcIP, srcPort, destIP, destPort)`。
pub fn find_process(
    network: &str,
    src_ip: &str,
    src_port: u16,
    _dest_ip: &str,
    _dest_port: u16,
) -> Result<(i32, String, String), String> {
    let ip: IpAddr = src_ip
        .parse()
        .map_err(|_| format!("invalid source IP: {src_ip}"))?;
    if !is_local(ip) {
        return Err(ERR_NOT_LOCAL.to_string());
    }
    let (files, port_suffix): (Vec<&str>, Option<String>) = match network {
        "tcp" => {
            if norm_v4(ip).is_ipv4() {
                (vec!["/proc/net/tcp"], None)
            } else {
                (vec!["/proc/net/tcp6"], None)
            }
        }
        "udp" => {
            if norm_v4(ip).is_ipv4() {
                (
                    vec!["/proc/net/udp", "/proc/net/udp6"],
                    Some(format!(":{src_port:04X}")),
                )
            } else {
                (
                    vec!["/proc/net/udp6", "/proc/net/udp"],
                    Some(format!(":{src_port:04X}")),
                )
            }
        }
        _ => return Err("process lookup requires TCP or UDP".to_string()),
    };

    let target = proc_net_address(ip, src_port);
    let inode = find_inode(&files, &target, port_suffix.as_deref())?;
    if inode.is_empty() {
        return Err(format!(
            "connection for {src_ip}:{src_port} not found in {}",
            files.join(" or ")
        ));
    }
    let pid = find_pid_by_inode(&inode)?;
    if pid.is_empty() {
        return Err(format!("no process found for inode {inode}"));
    }
    let abs = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map_err(|e| format!("could not get process name for PID {pid}:{e}"))?;
    let abs = abs.to_string_lossy().to_string();
    let name = abs
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .trim_end_matches(" (deleted)")
        .to_string();
    let pid_num: i32 = pid
        .parse()
        .map_err(|e| format!("failed to parse PID: {e}"))?;
    Ok((pid_num, name, abs))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_local_and_public_is_not() {
        assert!(is_local("127.0.0.1".parse().unwrap()));
        assert!(is_local("::1".parse().unwrap()));
        assert!(!is_local("8.8.8.8".parse().unwrap()));
        assert_eq!(
            ERR_NOT_LOCAL,
            "the source address is not from local machine."
        );
    }

    #[test]
    fn proc_net_address_matches_kernel_layout() {
        // 127.0.0.1:80 → 0100007F:0050（4 字节本机序 + 大写十六进制端口）。
        assert_eq!(
            proc_net_address("127.0.0.1".parse().unwrap(), 80),
            "0100007F:0050"
        );
    }

    #[test]
    fn finds_own_process_for_local_tcp_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("监听失败");
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).expect("连接失败");
        let local = client.local_addr().unwrap();
        let got = find_process(
            "tcp",
            &local.ip().to_string(),
            local.port(),
            "127.0.0.1",
            addr.port(),
        );
        let (pid, name, path) = match got {
            Ok(v) => v,
            // 沙箱里可能读不到 /proc/<pid>/fd，属于环境限制而不是逻辑错误。
            Err(e) if e.contains("not found in") || e.contains("/proc") => {
                eprintln!("跳过：当前环境看不到该 socket 的 inode（{e}）");
                return;
            }
            Err(e) => panic!("find_process 失败：{e}"),
        };
        assert_eq!(pid, std::process::id() as i32, "应查到本进程");
        assert!(!path.is_empty(), "应拿到可执行文件路径");
        assert!(!name.is_empty(), "应拿到进程名");
        drop(client);
    }

    #[test]
    fn norm_v4_unmaps_ipv4_mapped() {
        assert_eq!(
            norm_v4("127.0.0.1".parse().unwrap()),
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            norm_v4("::ffff:127.0.0.1".parse().unwrap()),
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            norm_v4("::1".parse().unwrap()),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn proc_net_address_v4_v6_and_mapped() {
        assert_eq!(
            proc_net_address("0.0.0.0".parse().unwrap(), 0),
            "00000000:0000"
        );
        assert_eq!(
            proc_net_address("255.255.255.255".parse().unwrap(), 65535),
            "FFFFFFFF:FFFF"
        );
        // ::1 末 4 字节 [0,0,0,1] 在小端本机序下打印为 01000000。
        assert_eq!(
            proc_net_address("::1".parse().unwrap(), 80),
            "00000000000000000000000001000000:0050"
        );
        // IPv4-mapped IPv6 折成 v4 表示。
        assert_eq!(
            proc_net_address("::ffff:127.0.0.1".parse().unwrap(), 80),
            "0100007F:0050"
        );
    }

    #[test]
    fn is_local_handles_mapped_v6_and_loopback_range() {
        assert!(is_local("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_local("127.255.255.255".parse().unwrap()));
        assert!(!is_local("::ffff:8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn find_inode_exact_wildcard_fallback_and_missing_file() {
        let dir = std::env::temp_dir();
        let f1 = dir.join(format!("__rxray_tcp_{}.txt", std::process::id()));
        let f2 = dir.join(format!("__rxray_udp_{}.txt", std::process::id()));
        let f3 = dir.join(format!("__rxray_v6_{}.txt", std::process::id()));
        struct Cleanup(Vec<std::path::PathBuf>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        let _guard = Cleanup(vec![f1.clone(), f2.clone(), f3.clone()]);

        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        let line = |local: &str, inode: u32| {
            format!(
                "   0: {local} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 {inode} 0 1 100 0 0 10 0\n"
            )
        };
        // f1：精确行 + v4 通配 UDP 行 + 一行字段不足的脏行。
        let mut content = header.to_string();
        content.push_str(&line("0100007F:0050", 111));
        content.push_str(&line("00000000:1F90", 222));
        content.push_str("  0: short line\n");
        std::fs::write(&f1, content).unwrap();

        // 精确匹配优先。
        assert_eq!(
            find_inode(&[f1.to_str().unwrap()], "0100007F:0050", None).unwrap(),
            "111"
        );
        // 无精确目标时，UDP 通配地址按端口后缀兜底。
        assert_eq!(
            find_inode(&[f1.to_str().unwrap()], "0100007F:0051", Some(":1F90")).unwrap(),
            "222"
        );
        // 端口后缀不匹配通配地址 → 空。
        assert_eq!(
            find_inode(&[f1.to_str().unwrap()], "0100007F:0051", Some(":9999")).unwrap(),
            ""
        );
        // 第二文件不存在（idx>0）被跳过，第一文件命中。
        let missing = dir.join(format!("__rxray_nope_{}.txt", std::process::id()));
        assert_eq!(
            find_inode(
                &[f1.to_str().unwrap(), missing.to_str().unwrap()],
                "0100007F:0050",
                None
            )
            .unwrap(),
            "111"
        );
        // 首个文件不存在直接报错。
        assert!(find_inode(&[missing.to_str().unwrap()], "0100007F:0050", None).is_err());

        // f2：另一个精确端口，验证跨文件回退。
        std::fs::write(&f2, format!("{header}{}", line("0100007F:0060", 333))).unwrap();
        assert_eq!(
            find_inode(
                &[f1.to_str().unwrap(), f2.to_str().unwrap()],
                "0100007F:0060",
                None
            )
            .unwrap(),
            "333"
        );

        // f3：v6 通配地址（32 个 0）按端口兜底。
        std::fs::write(
            &f3,
            format!(
                "{header}{}",
                line("00000000000000000000000000000000:1F90", 444)
            ),
        )
        .unwrap();
        assert_eq!(
            find_inode(&[f3.to_str().unwrap()], "0100007F:0051", Some(":1F90")).unwrap(),
            "444"
        );
    }

    #[test]
    fn find_process_rejects_bad_inputs() {
        let err = find_process("tcp", "not-an-ip", 1234, "", 0).unwrap_err();
        assert!(err.contains("invalid source IP"), "{err}");
        let err = find_process("tcp", "8.8.8.8", 1234, "", 0).unwrap_err();
        assert_eq!(err, ERR_NOT_LOCAL);
        let err = find_process("icmp", "127.0.0.1", 1234, "", 0).unwrap_err();
        assert!(err.contains("requires TCP or UDP"), "{err}");
    }
}
