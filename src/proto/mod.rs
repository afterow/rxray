//! 代理协议：出入站编解码、freedom/vision/mux 等数据面实现。

// 本组按官方实现保留完整表面（常量、构造器、setter、未接线分支），
// 运行期不一定全部从启动路径可达，故在此组级放行 `dead_code`。
#![allow(dead_code)]

pub(crate) mod dns_out;
pub(crate) mod drain;
pub(crate) mod freedom_fragment;
pub(crate) mod freedom_noise;
pub(crate) mod http_resp_rewrite;
pub(crate) mod httpin;
pub(crate) mod hysteria;
pub(crate) mod hysteria_proxy;
pub(crate) mod hysteria_server;
pub(crate) mod l3stack;
pub(crate) mod mux;
pub(crate) mod send_through;
pub(crate) mod session_history;
pub(crate) mod shadowsocks;
pub(crate) mod socks;
pub(crate) mod ss2022;
pub(crate) mod ss2022_udp;
pub(crate) mod ss_udp;
pub(crate) mod trojan;
pub(crate) mod trojan_server;
pub(crate) mod udp;
pub(crate) mod user_index;
pub(crate) mod vision;
pub(crate) mod vless;
pub(crate) mod vless_enc;
pub(crate) mod vless_server;
pub(crate) mod vmess;
pub(crate) mod vmess_server;
pub(crate) mod vmess_stream;
pub(crate) mod wireguard;
pub(crate) mod wireguard_out;
