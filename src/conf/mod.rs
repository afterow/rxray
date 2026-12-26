//! 配置：解析、格式转换、合并、规范化与 CLI 帮助文本。

// 本组按官方实现保留完整表面（常量、构造器、setter、未接线分支），
// 运行期不一定全部从启动路径可达，故在此组级放行 `dead_code`。
#![allow(dead_code)]

pub(crate) mod cmdhelp;
pub(crate) mod cmdhelp_api;
pub(crate) mod config;
pub(crate) mod configfmt;
pub(crate) mod confpb;
pub(crate) mod dumpnorm;
pub(crate) mod gencmd;
pub(crate) mod geodata;
pub(crate) mod jsonspan;
pub(crate) mod mergeconf;
pub(crate) mod pb2conf;
pub(crate) mod pbconfig;
pub(crate) mod pbjson;
pub(crate) mod rawjson;
pub(crate) mod remote;
