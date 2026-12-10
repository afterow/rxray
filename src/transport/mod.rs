//! 传输与伪装：TLS/QUIC/H2/H3/WS/gRPC/KCP、XHTTP、finalmask 与 MASQUE。

// 本组按官方实现保留完整表面（常量、构造器、setter、未接线分支），
// 运行期不一定全部从启动路径可达，故在此组级放行 `dead_code`。
#![allow(dead_code)]

pub(crate) mod browser_dialer;
pub(crate) mod cert;
pub(crate) mod finalmask_udp;
pub(crate) mod fragment_stream;
pub(crate) mod grpc;
#[allow(dead_code)]
pub(crate) mod h3_min;
pub(crate) mod h3_qpack;
pub(crate) mod hdr_custom;
pub(crate) mod hdr_custom_conf;
pub(crate) mod http2;
pub(crate) mod http3;
pub(crate) mod kcp;
pub(crate) mod maskfilter;
pub(crate) mod masque;
pub(crate) mod masque_fragment;
pub(crate) mod masque_h2;
pub(crate) mod masque_h2_server;
pub(crate) mod masque_h3;
pub(crate) mod masque_netstack;
pub(crate) mod masque_out;
pub(crate) mod masque_warp;
pub(crate) mod mkcp_legacy;
pub(crate) mod noise_mask;
pub(crate) mod peer_verify;
pub(crate) mod quic_cc;
pub(crate) mod quic_params;
pub(crate) mod quinn_migrate;
pub(crate) mod raw_http_obfs;
pub(crate) mod realm;
#[cfg(feature = "rustls-p521")]
pub(crate) mod rustls_p521;
pub(crate) mod socks_udp;
pub(crate) mod sudoku;
pub(crate) mod sudoku_stream;
pub(crate) mod suite;
pub(crate) mod tls13;
pub(crate) mod tls13_server;
pub(crate) mod tls_cert;
pub(crate) mod tls_tools;
pub(crate) mod udp_filter;
pub(crate) mod ws;
pub(crate) mod xdrive;
pub(crate) mod xdrive_gdrive;
pub(crate) mod xdrive_s3;
pub(crate) mod xdrive_template;
pub(crate) mod xhttp;
pub(crate) mod xmc_conf;
pub(crate) mod xmc_crypto;
pub(crate) mod xmc_padding;
pub(crate) mod xmc_protocol;
pub(crate) mod xmc_stream;
pub(crate) mod xpadding;
