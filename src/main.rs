//! rxray 入口：模块声明、全局预导入与进程启动。

mod blake3_kdf;
mod logsink;
mod session;
mod drain;
mod vless_enc;
mod cert;
mod cmdhelp;
mod cmdhelp_api;
mod api_cli;
mod config;
mod mergeconf;
mod dumpnorm;
mod godur;
mod tls_tools;
mod gencmd;
mod jsonspan;
mod pbjson;
mod configfmt;
mod confpb;
mod pbconfig;
mod socks;
mod http_resp_rewrite;
mod sudoku;
mod sudoku_stream;
mod hdr_custom;
mod mkcp_legacy;
mod xdns;
mod xicmp;
mod hdr_custom_conf;
mod noise_mask;
mod xmc_conf;
mod xmc_crypto;
mod xmc_padding;
mod xmc_protocol;
mod xmc_stream;
mod quinn_migrate;
mod finalmask_udp;
mod udp_filter;
mod tls13;
mod suite;
mod tls13_server;
mod vmess;
mod vmess_stream;
mod session_history;
mod vmess_server;
mod vless_server;
mod vless;
mod vision;
mod ws;
mod xhttp;
mod kcp;
mod api;
mod httpin;
mod trojan;
mod tls_cert;
mod trojan_server;
mod shadowsocks;
mod ss_udp;
mod ss2022;
mod ss2022_udp;
mod dns;
mod geoip;
mod geosite;
mod dns_out;
mod wireguard;
mod wireguard_out;
mod hysteria;
mod hysteria_proxy;
mod hysteria_server;
mod masque;
mod masque_h2;
mod fragment_stream;
mod sniff;
mod freedom_fragment;
mod go_rand;
mod freedom_noise;
mod send_through;
mod masque_fragment;
mod masque_h2_server;
mod masque_h3;
mod peer_verify;
mod raw_http_obfs;
mod realm;
mod quic_cc;
mod quic_params;
mod masque_out;
mod masque_netstack;
mod stats;
#[allow(dead_code)]
mod h3_min;
mod h3_qpack;
mod metrics;
mod route;
mod mux;
mod udp;
mod xpadding;
mod sockopt;
mod finalrule;
mod maskfilter;
mod http2;
mod http3;
mod grpc;

// 全局预导入：各 `app::*` 模块统一 `use crate::*;`，公共类型（配置、IO、原子量、
// 时间）在这里一次性放出，避免每个模块重复写同一串 `use`。
pub(crate) use config::{parse_reality_privkey, parse_reality_pubkey, parse_uuid, StreamSettings, Config};
pub(crate) use std::io;
pub(crate) use std::pin::Pin;
pub(crate) use std::task::{Context, Poll};
pub(crate) use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
pub(crate) use tokio::net::{TcpListener, TcpStream};
pub(crate) use x25519_dalek::StaticSecret;
pub(crate) use std::sync::Arc;

pub(crate) use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
pub(crate) use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
pub(crate) use std::path::PathBuf;
pub(crate) use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
pub(crate) use std::sync::{Mutex, OnceLock};
pub(crate) use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub(crate) use tokio::net::UdpSocket;

mod app;

pub(crate) use app::{
    stream::*,
    log::*,
    cli::*,
    validate::*,
    loader::*,
    boot::*,
    dnsconf::*,
    outbound::*,
    udpdirect::*,
    run::*,
    inbounds::*,
    dispatch::*,
    proxies::*,
    observatory::*,
    runserver::*,
    checks::*,
    transport::*,
    udp::*,
    router::*,
    socksout::*,
    serve::*,
};

fn main() {
    // `handle` 的各出站分支把 `open_transport`（future 体积很大）包进了重试循环，
    // 直接把 `handle` 的 future 撑大；tokio 默认 2MB 的 worker 栈会 stack overflow
    // （批次 390 的 vless_tcp_forward 复现）。官方 Go 协程栈可增长，这里给足 16MB。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(16 * 1024 * 1024)
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
}
