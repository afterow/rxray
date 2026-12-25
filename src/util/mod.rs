//! 通用工具：随机数、时长解析、KDF 与 session id。

// 本组按官方实现保留完整表面（常量、构造器、setter、未接线分支），
// 运行期不一定全部从启动路径可达，故在此组级放行 `dead_code`。
#![allow(dead_code)]

pub(crate) mod blake3_kdf;
pub(crate) mod browser;
pub(crate) mod configfetch;
pub(crate) mod go_rand;
pub(crate) mod godur;
pub(crate) mod lockok;
pub(crate) mod session;
