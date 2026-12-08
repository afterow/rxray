//! `find_process` 的 Windows 桩。
//!
//! 官方 Windows 版走 `GetExtendedTcpTable`/`GetExtendedUdpTable` 与
//! `OpenProcess`，rxray 尚未移植；这里只保证接口可编译，查询时明确失败。

pub const ERR_NOT_LOCAL: &str = "the source address is not from local machine.";

pub fn find_process(
    _network: &str,
    _src_ip: &str,
    _src_port: u16,
    _dest_ip: &str,
    _dest_port: u16,
) -> Result<(i32, String, String), String> {
    Err("process lookup is not implemented on Windows".to_string())
}
