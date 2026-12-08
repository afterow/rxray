//! Windows 下的 ICMP socket 桩。
//!
//! 官方 `finalmask/xicmp` 依赖 Linux 的 ping/raw socket 与 `IP_PKTINFO`，rxray 的
//! Windows 基线尚未实现对应后端；这里保留同一组类型与接口，让上层模块能编译，
//! 运行到 ICMP 隧道时返回明确的「不支持」而不是编译期失败。

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use super::link::{IcmpIo, Inbox, SrcIo};

/// 一次发送请求，字段与 Linux 版保持一致，仅用于接口兼容。
pub struct SendReq {
    pub dst: IpAddr,
    pub src: Option<IpAddr>,
    pub ty: u8,
    pub id: u16,
    pub seq: u16,
    pub data: Vec<u8>,
}

pub struct OsIcmp {
    pub inbox: Inbox,
    pub dgram: bool,
}

impl OsIcmp {
    pub fn bind(_dgram: bool, _server: bool, _inbox: Inbox) -> io::Result<Arc<Self>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "xicmp: ICMP socket is not implemented on Windows",
        ))
    }

    pub fn send_req(&self, _req: SendReq) {}
}

impl IcmpIo for OsIcmp {
    fn send(&self, _dst: IpAddr, _ty: u8, _id: u16, _seq: u16, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "xicmp: ICMP socket is not implemented on Windows",
        ))
    }
}

impl SrcIo for OsIcmp {
    fn send_req_with_src(
        &self,
        _dst: IpAddr,
        _src: Option<IpAddr>,
        _ty: u8,
        _id: u16,
        _seq: u16,
        _data: &[u8],
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "xicmp: ICMP socket is not implemented on Windows",
        ))
    }
}

impl Drop for OsIcmp {
    fn drop(&mut self) {
        self.inbox.close();
    }
}
