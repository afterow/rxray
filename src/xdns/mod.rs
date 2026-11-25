//! 官方 `transport/internet/finalmask/xdns` 的 Rust 实现（DNS 隧道型 UDP 伪装）。
//!
//! 客户端把载荷 base32 编进域名，向配置的 DNS resolver 发查询；服务端是一个 DNS 服务器，
//! 从查询名里解出载荷、把回包切成 Answer 记录挂在同一次查询的应答里。

pub mod config;
pub mod doh;
pub mod dns;
pub mod domain;
pub mod frag;
pub mod resp;
pub mod send;
pub mod socket;

pub use domain::Domain;
