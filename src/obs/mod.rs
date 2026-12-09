//! 可观测性：流量统计、expvar、stats gRPC 与日志落地。

// 本组按官方实现保留完整表面（常量、构造器、setter、未接线分支），
// 运行期不一定全部从启动路径可达，故在此组级放行 `dead_code`。
#![allow(dead_code)]

pub(crate) mod api;
pub(crate) mod api_cli;
pub(crate) mod conn_slot;
pub(crate) mod logsink;
pub(crate) mod metrics;
pub(crate) mod stats;
