//! `find_process` 的 Windows 实现。
//!
//! 官方（`common/net/find_process_windows.go`）用 `GetExtendedTcpTable` /
//! `GetExtendedUdpTable` 拿全表，按「本地地址 + 本地端口」找到 owning pid，再
//! `OpenProcess` + `QueryFullProcessImageNameW` 取可执行文件路径。
//!
//! 这里把表当字节处理，解析和匹配都在 `net::proctable` 里（跨平台，有单测）；
//! 本文件只做三件事：取表、取进程路径、把两边接起来。

use std::ffi::c_void;
use std::net::IpAddr;

use crate::net::proctable::{self, RowSpec, TCP4, TCP6, UDP4, UDP6};

pub const ERR_NOT_LOCAL: &str = "the source address is not from local machine.";

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
/// `ERROR_INSUFFICIENT_BUFFER`：第一次探测长度时内核就返回它。
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// 取整张表。TCP 用官方那个 4（`TCP_TABLE_OWNER_PID_CONNECTIONS`，只列已连接项），
/// UDP 用 `UDP_TABLE_OWNER_PID` = 1。
unsafe fn table(tcp: bool, family: u32) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    };

    let mut size = 0u32;
    let rc = if tcp {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    } else {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
        return Err(format!(
            "GetExtended{}Table(size) failed: {rc}",
            if tcp { "Tcp" } else { "Udp" }
        ));
    }
    if size < 4 {
        return Err("not found".to_string());
    }
    let mut buf = vec![0u8; size as usize];
    let rc = if tcp {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            family,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    } else {
        GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != 0 {
        return Err(format!(
            "GetExtended{}Table failed: {rc}",
            if tcp { "Tcp" } else { "Udp" }
        ));
    }
    buf.truncate(size as usize);
    Ok(buf)
}

/// `OpenProcess` + `QueryFullProcessImageNameW`。权限不够（系统进程等）就把错误往上抛。
unsafe fn exe_path(pid: u32) -> Result<String, String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    if handle.is_null() {
        return Err("failed to open process".to_string());
    }
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
    CloseHandle(handle);
    if ok == 0 {
        return Err("failed to get process path".to_string());
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

pub fn find_process(
    network: &str,
    src_ip: &str,
    src_port: u16,
    _dest_ip: &str,
    _dest_port: u16,
) -> Result<(i32, String, String), String> {
    let ip: IpAddr = src_ip
        .parse()
        .map_err(|_| format!("invalid source address: {src_ip}"))?;
    if !proctable::is_local(ip) {
        return Err(ERR_NOT_LOCAL.to_string());
    }
    let ip = proctable::unmap(ip);
    let (tcp, spec): (bool, &RowSpec) = match (network, ip) {
        ("tcp", IpAddr::V4(_)) => (true, &TCP4),
        ("tcp", IpAddr::V6(_)) => (true, &TCP6),
        ("udp", IpAddr::V4(_)) => (false, &UDP4),
        ("udp", IpAddr::V6(_)) => (false, &UDP6),
        _ => return Err(format!("unsupported network type: {network}")),
    };
    let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
    let buf = unsafe { table(tcp, family)? };
    let pid = proctable::search(&buf, spec, ip, src_port)?;
    let path = unsafe { exe_path(pid)? };
    // 官方 `filepath.ToSlash` + 取 basename + 去掉结尾 `.exe`（大小写敏感，照抄）。
    let path = path.replace('\\', "/");
    let base = path.rsplit('/').next().unwrap_or("");
    let name = base.strip_suffix(".exe").unwrap_or(base).to_string();
    Ok((pid as i32, name, path))
}
