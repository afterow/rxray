//! 官方 `transport/internet/xdrive`：把一条连接切成分片，写进对象存储的目录树，
//! 对端轮询目录把分片读出来 —— 一条「对象存储上的隧道」。
//!
//! 本模块只实现 `service: "local"`（本地目录）这一条路径，因为官方 `localStorage`
//! 没有实现 `slotStore`，所以它走的是 WAL 分片路径（`wal.go`），不走 `slots.go`
//! 的环形槽位。对象布局与官方一致：
//!
//! ```text
//! sessions/<nanos>-<session>         客户端宣告（local 下内容为空）
//! streams/<session>/c2s/<seq>.seg    客户端 -> 服务端
//! streams/<session>/s2c/<seq>.seg    服务端 -> 客户端
//! streams/<session>/c2s/<seq>.end    该方向结束
//! streams/<session>/c2s/<seq>.err    该方向写入失败
//! ```
//!
//! 读方向按 `seq` 严格顺序消费，读到即删；缺失但更后面的分片已出现时按
//! `holeTimeout` 报错（对端丢了分片）。s3 / google-drive / template 仍在运行期拒绝。

use crate::util::lockok::LockOk;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::config::XdriveSettings;
use sha2::{Digest, Sha256};

pub(crate) const SESSIONS_DIR: &str = "sessions";
pub(crate) const STREAMS_DIR: &str = "streams";
pub(crate) const UPLINK_DIR: &str = "c2s";
pub(crate) const DOWNLINK_DIR: &str = "s2c";

const SEG_SUFFIX: &str = ".seg";
const END_SUFFIX: &str = ".end";
const ERR_SUFFIX: &str = ".err";
/// 官方 `commitSuffix`：只有 `template` 后端要写这个副文件。
const COMMIT_SUFFIX: &str = ".commit";
const WAL_COMMIT_MAGIC: &[u8; 8] = b"XDWALC01";
const WAL_COMMIT_BYTES: usize = 8 + 8 + 32;
const MAX_COALESCED_TICKS: u32 = 8;
const TEMP_PREFIX: &str = ".xdrive-tmp-";

const DEFAULT_SEGMENT_BYTES: usize = 512 * 1024;
const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_CONCURRENCY: usize = 8;
const MAX_CONCURRENCY: usize = 256;

/// 官方 `params.go` 的运行参数（`0` 一律回落到默认值，超上限夹紧）。
#[derive(Clone, Debug)]
pub struct Params {
    pub segment_bytes: usize,
    pub flush_interval: Duration,
    pub min_poll_interval: Duration,
    pub max_poll_interval: Duration,
    pub eager_window: Duration,
    pub hole_timeout: Duration,
    pub session_ttl: Duration,
    pub concurrency: usize,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            segment_bytes: DEFAULT_SEGMENT_BYTES,
            flush_interval: Duration::from_millis(20),
            min_poll_interval: Duration::from_millis(50),
            max_poll_interval: Duration::from_millis(500),
            eager_window: Duration::from_secs(2),
            hole_timeout: Duration::from_secs(30),
            session_ttl: Duration::from_secs(5 * 60),
            concurrency: DEFAULT_CONCURRENCY,
        }
    }
}

fn millis(value: Option<u32>, fallback: Duration) -> Duration {
    match value {
        Some(0) | None => fallback,
        Some(v) => Duration::from_millis(v as u64),
    }
}

fn seconds(value: Option<u32>, fallback: Duration) -> Duration {
    match value {
        Some(0) | None => fallback,
        Some(v) => Duration::from_secs(v as u64),
    }
}

fn capped(value: Option<u32>, fallback: usize, limit: usize) -> usize {
    match value {
        Some(0) | None => fallback,
        Some(v) => (v as usize).min(limit),
    }
}

impl Params {
    /// 官方 `paramsFromConfig`（`local` 不是 `slotStore`，所以不走 `paramsForStorage`
    /// 里那套 Drive 默认值）。
    pub fn from_settings(x: Option<&XdriveSettings>) -> Params {
        let d = Params::default();
        let Some(x) = x else {
            return d;
        };
        let mut p = Params {
            segment_bytes: capped(x.segment_bytes, d.segment_bytes, MAX_SEGMENT_BYTES),
            flush_interval: millis(x.flush_interval_ms, d.flush_interval),
            min_poll_interval: millis(x.poll_interval_ms, d.min_poll_interval),
            max_poll_interval: millis(x.max_poll_interval_ms, d.max_poll_interval),
            eager_window: millis(x.eager_window_ms, d.eager_window),
            hole_timeout: millis(x.hole_timeout_ms, d.hole_timeout),
            session_ttl: seconds(x.session_ttl_seconds, d.session_ttl),
            concurrency: capped(x.concurrency, d.concurrency, MAX_CONCURRENCY),
        };
        if p.max_poll_interval < p.min_poll_interval {
            p.max_poll_interval = p.min_poll_interval;
        }
        p
    }
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub(crate) fn new_session_id() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn announce_name(at_nanos: u128, session: &str) -> String {
    format!("{SESSIONS_DIR}/{at_nanos}-{session}")
}

/// 官方 `parseAnnounce`：`<nanos>-<session>`，两边都不能空。
pub(crate) fn parse_announce(entry: &str) -> Option<(&str, u128)> {
    let dash = entry.find('-')?;
    if dash == 0 || dash == entry.len() - 1 {
        return None;
    }
    let nanos: u128 = entry[..dash].parse().ok()?;
    Some((&entry[dash + 1..], nanos))
}

pub(crate) fn session_prefix(session: &str) -> String {
    format!("{STREAMS_DIR}/{session}")
}

pub(crate) fn uplink_prefix(session: &str) -> String {
    format!("{}/{UPLINK_DIR}", session_prefix(session))
}

pub(crate) fn downlink_prefix(session: &str) -> String {
    format!("{}/{DOWNLINK_DIR}", session_prefix(session))
}

fn object_name(prefix: &str, seq: i64, suffix: &str) -> String {
    format!("{prefix}/{seq:09}{suffix}")
}

/// 官方 `parseEntry`：`<seq>.seg` / `.end` / `.err`，`seq` 必须非负十进制。
fn parse_entry(name: &str) -> Option<(i64, &'static str)> {
    let dot = name.rfind('.')?;
    let suffix = match &name[dot..] {
        SEG_SUFFIX => SEG_SUFFIX,
        END_SUFFIX => END_SUFFIX,
        ERR_SUFFIX => ERR_SUFFIX,
        _ => return None,
    };
    let seq: i64 = name[..dot].parse().ok()?;
    if seq < 0 {
        return None;
    }
    Some((seq, suffix))
}

/// 官方 `parseCommitEntry` 的等价物：`<seq>.commit` 只用来判断「更后面是否已有分片」。
fn parse_commit_seq(name: &str) -> Option<i64> {
    let seq: i64 = name.strip_suffix(COMMIT_SUFFIX)?.parse().ok()?;
    if seq < 0 {
        return None;
    }
    Some(seq)
}

/// 官方 `encodeWALCommit`：8 字节 magic + 大端长度 + 分片 sha256。
fn encode_wal_commit(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WAL_COMMIT_BYTES);
    out.extend_from_slice(WAL_COMMIT_MAGIC);
    out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(&Sha256::digest(data));
    out
}

/// 官方 `validWALCommit`：长度、magic、分片长度上限、长度与 sha256 都要对得上。
fn valid_wal_commit(commit: &[u8], data: &[u8]) -> bool {
    if commit.len() != WAL_COMMIT_BYTES || &commit[..8] != WAL_COMMIT_MAGIC {
        return false;
    }
    if data.is_empty() || data.len() > MAX_SEGMENT_BYTES {
        return false;
    }
    let mut len = [0u8; 8];
    len.copy_from_slice(&commit[8..16]);
    if u64::from_be_bytes(len) != data.len() as u64 {
        return false;
    }
    commit[16..] == Sha256::digest(data)[..]
}

// ---------------------------------------------------------------- local storage

/// 官方 `localStorage`：一个目录就是一块对象存储，`Put` 用临时文件 + rename
/// 保证原子可见（对端轮询时不会读到半个分片）。
#[derive(Clone, Debug)]
pub struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    pub fn new(root: &str) -> Result<Self, String> {
        if root.is_empty() {
            return Err("empty \"remoteFolder\"".into());
        }
        let path = PathBuf::from(root);
        std::fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create remote folder: {e}"))?;
        Ok(LocalStorage { root: path })
    }

    fn resolve(&self, name: &str) -> Result<PathBuf, String> {
        let mut clean = PathBuf::new();
        for part in name.split('/') {
            match part {
                "" | "." => {}
                ".." => return Err(format!("invalid object name: {name}")),
                p if p.starts_with(TEMP_PREFIX) => {
                    return Err(format!("reserved object name: {name}"))
                }
                p => clean.push(p),
            }
        }
        if clean.as_os_str().is_empty() {
            return Err(format!("invalid object name: {name}"));
        }
        Ok(self.root.join(clean))
    }

    pub async fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let full = self.resolve(name)?;
        let dir = full.parent().map(Path::to_path_buf).unwrap_or_default();
        let name = name.to_string();
        let data = data.to_vec();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("failed to create folder {}: {e}", dir.display()))?;
            let tmp = dir.join(format!("{TEMP_PREFIX}{}", new_session_id()));
            std::fs::write(&tmp, &data).map_err(|e| format!("failed to write {name}: {e}"))?;
            std::fs::rename(&tmp, &full).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("failed to commit {name}: {e}")
            })
        })
        .await
        .map_err(|e| format!("local storage join error: {e}"))?
    }

    pub async fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        let full = self.resolve(name)?;
        let name = name.to_string();
        tokio::task::spawn_blocking(move || match std::fs::read(&full) {
            Ok(data) => Ok(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err("not found".to_string()),
            Err(e) => Err(format!("failed to read {name}: {e}")),
        })
        .await
        .map_err(|e| format!("local storage join error: {e}"))?
    }

    pub async fn delete(&self, name: &str) -> Result<(), String> {
        let full = self.resolve(name)?;
        let name = name.to_string();
        tokio::task::spawn_blocking(move || {
            match std::fs::remove_dir_all(&full) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {}
                Err(e) => return Err(format!("failed to delete {name}: {e}")),
            }
            match std::fs::remove_file(&full) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("failed to delete {name}: {e}")),
            }
        })
        .await
        .map_err(|e| format!("local storage join error: {e}"))?
    }

    /// 官方 `List` 是**一层**目录列举，返回文件名（不含前缀）。
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let full = match self.resolve(prefix) {
            Ok(p) => p,
            Err(e) if e.contains("not found") => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        tokio::task::spawn_blocking(move || match std::fs::read_dir(&full) {
            Ok(rd) => {
                let mut out = Vec::new();
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with(TEMP_PREFIX) {
                        continue;
                    }
                    out.push(name);
                }
                Ok(out)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("failed to list {}: {e}", full.display())),
        })
        .await
        .map_err(|e| format!("local storage join error: {e}"))?
    }
}

/// 各 service 的存储后端。目前只有 `local`。
#[derive(Clone, Debug)]
pub enum Storage {
    Local(LocalStorage),
    /// `service: "template"`：把每次操作变成一次可变模板的 REST 调用。
    Template(std::sync::Arc<crate::transport::xdrive_template::TemplateStorage>),
    /// `service: "s3"`：S3 兼容对象存储 + SigV4 签名。
    S3(std::sync::Arc<crate::transport::xdrive_s3::S3Storage>),
    /// `service: "google-drive"`：Drive REST + OAuth refresh token。
    GDrive(std::sync::Arc<crate::transport::xdrive_gdrive::GDriveStorage>),
}

impl Storage {
    /// 官方 `requiresWALCommit`：只有 `template` 后端要在分片旁边再写一个
    /// `<seq>.commit`，其他后端靠 ETag / rename 保证分片完整。
    pub fn requires_wal_commit(&self) -> bool {
        matches!(self, Storage::Template(_))
    }

    /// 官方 `newStorage` 的 service 分派：`local` / `template` / `s3` / `google-drive` 四个后端
    /// 都已实现；未知 service 按官方报错，不会静默退化成 `local`。
    pub fn build(x: Option<&XdriveSettings>) -> Result<Storage, String> {
        let service = x.and_then(|x| x.service.clone()).unwrap_or_default();
        match service.as_str() {
            "local" => {
                let folder = x.and_then(|x| x.remote_folder.clone()).unwrap_or_default();
                Ok(Storage::Local(LocalStorage::new(&folder)?))
            }
            "google-drive" => Ok(Storage::GDrive(std::sync::Arc::new(
                crate::transport::xdrive_gdrive::GDriveStorage::build(
                    x.ok_or_else(|| {
                        "service \"google-drive\" needs a \"google-drive\" object".to_string()
                    })?,
                )?,
            ))),
            "s3" => Ok(Storage::S3(std::sync::Arc::new(
                crate::transport::xdrive_s3::S3Storage::build(
                    x.ok_or_else(|| "service \"s3\" needs an \"s3\" object".to_string())?,
                )?,
            ))),
            "template" => {
                let Some(value) = x.and_then(|x| x.template.as_ref()) else {
                    return Err("infra/conf: service \"template\" needs a \"template\" object".into());
                };
                let folder = x
                    .and_then(|x| x.remote_folder.clone())
                    .unwrap_or_default();
                let secrets = x.map(|x| x.secrets.clone()).unwrap_or_default();
                Ok(Storage::Template(std::sync::Arc::new(
                    crate::transport::xdrive_template::TemplateStorage::build(
                        value, &folder, &secrets,
                    )?,
                )))
            }
            "" => Err("xdrive: \"service\" is required".into()),
            other => Err(format!(
                "infra/conf: unknown \"service\": \"{other}\", use \"google-drive\", \"template\", \"s3\" or \"local\""
            )),
        }
    }

    async fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        match self {
            Storage::Local(s) => s.put(name, data).await,
            Storage::Template(s) => {
                let (s, name, data) = (s.clone(), name.to_string(), data.to_vec());
                tokio::task::spawn_blocking(move || s.put(&name, &data))
                    .await
                    .map_err(|e| format!("template storage join error: {e}"))?
            }
            Storage::S3(s) => {
                let (s, name, data) = (s.clone(), name.to_string(), data.to_vec());
                tokio::task::spawn_blocking(move || s.put(&name, &data))
                    .await
                    .map_err(|e| format!("s3 storage join error: {e}"))?
            }
            Storage::GDrive(s) => {
                let (s, name, data) = (s.clone(), name.to_string(), data.to_vec());
                tokio::task::spawn_blocking(move || s.put(&name, &data))
                    .await
                    .map_err(|e| format!("google-drive storage join error: {e}"))?
            }
        }
    }

    async fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        match self {
            Storage::Local(s) => s.get(name).await,
            Storage::Template(s) => {
                let (s, name) = (s.clone(), name.to_string());
                tokio::task::spawn_blocking(move || s.get(&name))
                    .await
                    .map_err(|e| format!("template storage join error: {e}"))?
            }
            Storage::S3(s) => {
                let (s, name) = (s.clone(), name.to_string());
                tokio::task::spawn_blocking(move || s.get(&name))
                    .await
                    .map_err(|e| format!("s3 storage join error: {e}"))?
            }
            Storage::GDrive(s) => {
                let (s, name) = (s.clone(), name.to_string());
                tokio::task::spawn_blocking(move || s.get(&name))
                    .await
                    .map_err(|e| format!("google-drive storage join error: {e}"))?
            }
        }
    }

    async fn delete(&self, name: &str) -> Result<(), String> {
        match self {
            Storage::Local(s) => s.delete(name).await,
            Storage::Template(s) => {
                let (s, name) = (s.clone(), name.to_string());
                tokio::task::spawn_blocking(move || s.delete(&name))
                    .await
                    .map_err(|e| format!("template storage join error: {e}"))?
            }
            Storage::S3(s) => {
                let (s, name) = (s.clone(), name.to_string());
                tokio::task::spawn_blocking(move || s.delete(&name))
                    .await
                    .map_err(|e| format!("s3 storage join error: {e}"))?
            }
            Storage::GDrive(s) => {
                let (s, name) = (s.clone(), name.to_string());
                tokio::task::spawn_blocking(move || s.delete(&name))
                    .await
                    .map_err(|e| format!("google-drive storage join error: {e}"))?
            }
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        match self {
            Storage::Local(s) => s.list(prefix).await,
            Storage::Template(s) => {
                let (s, prefix) = (s.clone(), prefix.to_string());
                tokio::task::spawn_blocking(move || s.list(&prefix))
                    .await
                    .map_err(|e| format!("template storage join error: {e}"))?
            }
            Storage::S3(s) => {
                let (s, prefix) = (s.clone(), prefix.to_string());
                tokio::task::spawn_blocking(move || s.list(&prefix))
                    .await
                    .map_err(|e| format!("s3 storage join error: {e}"))?
            }
            Storage::GDrive(s) => {
                let (s, prefix) = (s.clone(), prefix.to_string());
                tokio::task::spawn_blocking(move || s.list(&prefix))
                    .await
                    .map_err(|e| format!("google-drive storage join error: {e}"))?
            }
        }
    }
}

// ---------------------------------------------------------------- wal writer

/// 写方向：把字节流切成 `<prefix>/<seq>.seg`，收尾写 `<seq>.end`；上传失败写
/// `<seq>.err` 让对端立刻知道（不然对端只能等 holeTimeout）。
pub struct WalWriter {
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    task: Option<JoinHandle<Result<(), String>>>,
    failed: Arc<Mutex<Option<String>>>,
}

impl WalWriter {
    pub fn new(storage: Storage, prefix: String, p: Params) -> WalWriter {
        let (tx, rx) = mpsc::unbounded_channel();
        let failed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let task = tokio::spawn(wal_writer_loop(storage, prefix, p, rx, failed.clone()));
        WalWriter {
            tx: Some(tx),
            task: Some(task),
            failed,
        }
    }

    /// 关掉输入侧并等后台任务把剩余分片刷完（含 `.end`）。
    pub async fn close(&mut self) {
        self.tx.take();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    pub fn write(&self, data: &[u8]) -> Result<usize, String> {
        if let Some(e) = self.failed.lock_ok().clone() {
            return Err(e);
        }
        let Some(tx) = self.tx.as_ref() else {
            return Err("write on closed xdrive connection".into());
        };
        tx.send(data.to_vec())
            .map_err(|_| "xdrive writer stopped".to_string())?;
        Ok(data.len())
    }
}

async fn wal_writer_loop(
    storage: Storage,
    prefix: String,
    p: Params,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    failed: Arc<Mutex<Option<String>>>,
) -> Result<(), String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut seq: i64 = 0;
    let mut last_size = 0usize;
    let mut held = 0u32;
    let mut ticker = tokio::time::interval(p.flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                match maybe {
                    Some(chunk) => {
                        buf.extend_from_slice(&chunk);
                        while buf.len() >= p.segment_bytes {
                            let n = p.segment_bytes;
                            let chunk: Vec<u8> = buf.drain(..n).collect();
                            let cur = seq;
                            seq += 1;
                            upload_segment(&storage, &prefix, cur, &chunk, &failed).await?;
                        }
                        last_size = buf.len();
                        held = 0;
                    }
                    None => break,
                }
            }
            _ = ticker.tick() => {
                if buf.is_empty() {
                    continue;
                }
                // 官方 `readyToFlush`：本 tick 里还在变长就先攒着，最多攒 8 个 tick。
                let grew = buf.len() > last_size;
                last_size = buf.len();
                if grew && held < MAX_COALESCED_TICKS {
                    held += 1;
                    continue;
                }
                held = 0;
                let n = buf.len().min(p.segment_bytes);
                let chunk: Vec<u8> = buf.drain(..n).collect();
                let cur = seq;
                seq += 1;
                upload_segment(&storage, &prefix, cur, &chunk, &failed).await?;
            }
            else => break,
        }
    }

    while !buf.is_empty() {
        let n = buf.len().min(p.segment_bytes);
        let chunk: Vec<u8> = buf.drain(..n).collect();
        let cur = seq;
        seq += 1;
        upload_segment(&storage, &prefix, cur, &chunk, &failed).await?;
    }
    storage
        .put(&object_name(&prefix, seq, END_SUFFIX), &[])
        .await
}

/// 官方 `walWriter.upload`：先写分片，`template` 后端再写 `<seq>.commit`；
/// 任一步失败都写 `<seq>.err` 让对端立刻知道。
async fn upload_segment(
    storage: &Storage,
    prefix: &str,
    seq: i64,
    chunk: &[u8],
    failed: &Arc<Mutex<Option<String>>>,
) -> Result<(), String> {
    let mut res = storage
        .put(&object_name(prefix, seq, SEG_SUFFIX), chunk)
        .await;
    if res.is_ok() && storage.requires_wal_commit() {
        res = storage
            .put(
                &object_name(prefix, seq, COMMIT_SUFFIX),
                &encode_wal_commit(chunk),
            )
            .await;
    }
    if let Err(e) = res {
        record_failure(storage, prefix, seq, &e, failed).await;
        return Err(e);
    }
    Ok(())
}

async fn record_failure(
    storage: &Storage,
    prefix: &str,
    seq: i64,
    err: &str,
    failed: &Arc<Mutex<Option<String>>>,
) {
    *failed.lock_ok() = Some(format!("failed to store segment: {err}"));
    let _ = storage
        .put(&object_name(prefix, seq, ERR_SUFFIX), &[])
        .await;
}

// ---------------------------------------------------------------- wal reader

/// 读方向：轮询目录，按 `seq` 顺序取分片、发给上层、删掉对象。
pub struct WalReader {
    rx: mpsc::Receiver<Vec<u8>>,
    err: Arc<Mutex<Option<String>>>,
    wake: Arc<Notify>,
    task: JoinHandle<()>,
}

impl WalReader {
    pub fn new(storage: Storage, prefix: String, p: Params) -> WalReader {
        let (tx, rx) = mpsc::channel(p.concurrency.max(1));
        let err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let wake = Arc::new(Notify::new());
        let task = tokio::spawn(wal_reader_loop(
            storage,
            prefix,
            p,
            tx,
            err.clone(),
            wake.clone(),
        ));
        WalReader {
            rx,
            err,
            wake,
            task,
        }
    }

    fn wake(&self) {
        self.wake.notify_one();
    }

    fn take_err(&self) -> Option<String> {
        self.err.lock_ok().clone()
    }
}

impl Drop for WalReader {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn wal_reader_loop(
    storage: Storage,
    prefix: String,
    p: Params,
    tx: mpsc::Sender<Vec<u8>>,
    err: Arc<Mutex<Option<String>>>,
    wake: Arc<Notify>,
) {
    let mut seq: i64 = 0;
    let mut delay = p.min_poll_interval;
    let mut active = Instant::now();
    let mut hole_since: Option<Instant> = None;

    loop {
        let polled = Instant::now();
        // ---- 一次 poll：list -> 按序取分片 -> 发出去 -> 删对象
        let mut advanced = false;
        let mut eof = false;
        match storage.list(&prefix).await {
            Err(e) => {
                *err.lock_ok() = Some(e);
                return;
            }
            Ok(listed) => {
                if !listed.is_empty() {
                    let need_commit = storage.requires_wal_commit();
                    let mut pending: HashMap<i64, (&'static str, String)> = HashMap::new();
                    let mut ahead = false;
                    for name in &listed {
                        if let Some((sq, suffix)) = parse_entry(name) {
                            pending.insert(sq, (suffix, name.clone()));
                            if sq > seq {
                                ahead = true;
                            }
                        } else if need_commit {
                            // 官方把 `<seq>.commit` 也算进「已经看到更后面」的观察窗口。
                            if let Some(sq) = parse_commit_seq(name) {
                                if sq > seq {
                                    ahead = true;
                                }
                            }
                        }
                    }

                    if !pending.contains_key(&seq) && ahead {
                        match hole_since {
                            None => hole_since = Some(Instant::now()),
                            Some(at) if at.elapsed() >= p.hole_timeout => {
                                *err.lock_ok() = Some(format!(
                                    "segment {seq} never arrived while later ones did, the peer lost it"
                                ));
                                return;
                            }
                            Some(_) => {}
                        }
                    } else {
                        hole_since = None;
                    }

                    // 逐块推进；每块的取/发/删都在这里串行，保证顺序。
                    while let Some((suffix, name)) = pending.get(&seq).cloned() {
                        if suffix == ERR_SUFFIX {
                            let _ = storage.delete(&format!("{prefix}/{name}")).await;
                            *err.lock_ok() =
                                Some(format!("the peer could not store segment {seq}"));
                            return;
                        }
                        if suffix == END_SUFFIX {
                            let _ = storage.delete(&format!("{prefix}/{name}")).await;
                            eof = true;
                            break;
                        }
                        if suffix != SEG_SUFFIX {
                            break;
                        }
                        let full = format!("{prefix}/{name}");
                        match storage.get(&full).await {
                            Ok(data) => {
                                if need_commit {
                                    // 官方 `walReader.fetch`：没有合法 `<seq>.commit` 就当作
                                    // 这块还没写完，留在下一轮再取。
                                    let commit_name = object_name(&prefix, seq, COMMIT_SUFFIX);
                                    let committed = match storage.get(&commit_name).await {
                                        Ok(commit) => valid_wal_commit(&commit, &data),
                                        Err(_) => false,
                                    };
                                    if !committed {
                                        break;
                                    }
                                    let _ = storage.delete(&commit_name).await;
                                }
                                if tx.send(data).await.is_err() {
                                    return;
                                }
                                let _ = storage.delete(&full).await;
                                seq += 1;
                                advanced = true;
                            }
                            // 对端可能刚好删掉，下一轮再看。
                            Err(e) if e == "not found" => break,
                            Err(e) => {
                                *err.lock_ok() = Some(e);
                                return;
                            }
                        }
                    }
                }
            }
        }
        if eof {
            return;
        }

        if advanced {
            active = Instant::now();
            delay = p.min_poll_interval;
        } else if active.elapsed() < p.eager_window {
            delay = p.min_poll_interval;
        } else {
            delay = (delay * 2).min(p.max_poll_interval);
        }

        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        tokio::select! {
            _ = &mut sleep => {}
            _ = wake.notified() => {
                active = Instant::now();
                delay = p.min_poll_interval;
                let spent = polled.elapsed();
                if spent < p.min_poll_interval {
                    tokio::time::sleep(p.min_poll_interval - spent).await;
                }
            }
        }
    }
}

// ---------------------------------------------------------------- conn

/// 一条 xdrive 连接：写方向进 `WalWriter`，读方向出 `WalReader`。
pub struct XdriveConn {
    writer: WalWriter,
    reader: WalReader,
    read_buf: Vec<u8>,
    read_pos: usize,
    closed: bool,
}

impl XdriveConn {
    pub fn new(
        storage: Storage,
        write_prefix: String,
        read_prefix: String,
        p: Params,
    ) -> XdriveConn {
        XdriveConn {
            writer: WalWriter::new(storage.clone(), write_prefix, p.clone()),
            reader: WalReader::new(storage, read_prefix, p),
            read_buf: Vec::new(),
            read_pos: 0,
            closed: false,
        }
    }

    fn poll_writer_done(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(task) = self.writer.task.as_mut() else {
            return Poll::Ready(());
        };
        match std::future::Future::poll(Pin::new(task), cx) {
            Poll::Ready(_) => {
                self.writer.task = None;
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for XdriveConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.read_pos >= this.read_buf.len() {
            match this.reader.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(data)) => {
                    this.read_buf = data;
                    this.read_pos = 0;
                }
                Poll::Ready(None) => {
                    // 读方向结束：有错误就抛出来（官方 `Err()` 缺省返回 EOF）。
                    if let Some(e) = this.reader.take_err() {
                        return Poll::Ready(Err(std::io::Error::other(e)));
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let n = buf.remaining().min(this.read_buf.len() - this.read_pos);
        buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
        this.read_pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for XdriveConn {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match this.writer.write(buf) {
            Ok(n) => {
                this.reader.wake();
                Poll::Ready(Ok(n))
            }
            Err(e) => Poll::Ready(Err(std::io::Error::other(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.closed {
            this.closed = true;
            // 关掉输入侧：后台任务把剩余分片刷完、写 `.end`。
            this.writer.tx.take();
        }
        match this.poll_writer_done(cx) {
            Poll::Ready(()) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for XdriveConn {
    fn drop(&mut self) {
        // 后台任务自己收尾（drain + `.end`）；这里只保证输入侧被关掉。
        self.writer.tx.take();
    }
}

// ---------------------------------------------------------------- dial / serve

/// 客户端：宣告一个 session，然后写 `c2s`、读 `s2c`。
pub async fn dial(x: Option<&XdriveSettings>) -> Result<XdriveConn, String> {
    let storage = Storage::build(x)?;
    let p = Params::from_settings(x);
    let session = new_session_id();
    storage
        .put(&announce_name(now_nanos(), &session), &[])
        .await?;
    Ok(XdriveConn::new(
        storage,
        uplink_prefix(&session),
        downlink_prefix(&session),
        p,
    ))
}

/// 服务端：轮询 `sessions/` 接受新 session。
pub async fn serve<F>(x: Option<&XdriveSettings>, mut on_conn: F) -> Result<(), String>
where
    F: FnMut(XdriveConn, String) + Send + 'static,
{
    let storage = Storage::build(x)?;
    let p = Params::from_settings(x);
    let mut first_seen: HashMap<String, Instant> = HashMap::new();
    let mut claimed: HashSet<String> = HashSet::new();
    let mut delay = p.min_poll_interval;
    let mut active = Instant::now();

    loop {
        let listed = storage.list(SESSIONS_DIR).await?;
        let now = Instant::now();
        let present: HashSet<String> = listed.iter().cloned().collect();
        first_seen.retain(|k, _| present.contains(k));
        for entry in &listed {
            first_seen.entry(entry.clone()).or_insert(now);
        }

        let mut accepted = false;
        for entry in listed {
            let full = format!("{SESSIONS_DIR}/{entry}");
            let Some((session, _)) = parse_announce(&entry) else {
                let _ = storage.delete(&full).await;
                continue;
            };
            let session = session.to_string();
            let age = first_seen
                .get(&entry)
                .map(|at| now.saturating_duration_since(*at))
                .unwrap_or_default();
            if age > p.session_ttl {
                let _ = storage.delete(&full).await;
                if !claimed.contains(&session) {
                    let _ = storage.delete(&session_prefix(&session)).await;
                }
                continue;
            }
            if !claimed.insert(session.clone()) {
                continue;
            }
            let _ = storage.delete(&full).await;
            accepted = true;
            let conn = XdriveConn::new(
                storage.clone(),
                downlink_prefix(&session),
                uplink_prefix(&session),
                p.clone(),
            );
            on_conn(conn, session);
        }

        if accepted {
            active = Instant::now();
            delay = p.min_poll_interval;
        } else if active.elapsed() < p.eager_window {
            delay = p.min_poll_interval;
        } else {
            delay = (delay * 2).min(p.max_poll_interval);
        }
        tokio::time::sleep(delay).await;
    }
}

/// 官方 `Listener.collect`：把长期没人接的 session 目录删掉。
pub async fn collect_idle(x: Option<&XdriveSettings>) -> Result<(), String> {
    let storage = Storage::build(x)?;
    let p = Params::from_settings(x);
    let mut idle_since: HashMap<String, Instant> = HashMap::new();
    loop {
        tokio::time::sleep(p.session_ttl / 2).await;
        let Ok(listed) = storage.list(STREAMS_DIR).await else {
            continue;
        };
        let present: HashSet<String> = listed.iter().cloned().collect();
        idle_since.retain(|k, _| present.contains(k));
        let now = Instant::now();
        for session in present {
            let since = *idle_since.entry(session.clone()).or_insert(now);
            if now.saturating_duration_since(since) >= p.session_ttl {
                let _ = storage.delete(&session_prefix(&session)).await;
                idle_since.remove(&session);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_announce_and_entries() {
        assert_eq!(parse_announce("123-abc"), Some(("abc", 123)));
        assert_eq!(parse_announce("123-"), None);
        assert_eq!(parse_announce("-abc"), None);
        assert_eq!(parse_announce("nanos-abc"), None);
        assert_eq!(parse_entry("000000007.seg"), Some((7, SEG_SUFFIX)));
        assert_eq!(parse_entry("000000007.end"), Some((7, END_SUFFIX)));
        assert_eq!(parse_entry("000000007.err"), Some((7, ERR_SUFFIX)));
        assert_eq!(parse_entry("000000007.txt"), None);
        assert_eq!(parse_entry("-1.seg"), None);
        assert_eq!(parse_entry("x.seg"), None);
        assert_eq!(object_name("p/c2s", 7, SEG_SUFFIX), "p/c2s/000000007.seg");
    }

    #[test]
    fn params_apply_defaults_and_caps() {
        let d = Params::default();
        assert_eq!(d.segment_bytes, 512 * 1024);
        let x = XdriveSettings {
            segment_bytes: Some(0),
            flush_interval_ms: Some(0),
            poll_interval_ms: Some(900),
            max_poll_interval_ms: Some(100),
            session_ttl_seconds: Some(0),
            concurrency: Some(9999),
            ..Default::default()
        };
        let p = Params::from_settings(Some(&x));
        assert_eq!(p.segment_bytes, d.segment_bytes);
        assert_eq!(p.flush_interval, d.flush_interval);
        assert_eq!(p.min_poll_interval, Duration::from_millis(900));
        // 官方把 max < min 夹成 min
        assert_eq!(p.max_poll_interval, Duration::from_millis(900));
        assert_eq!(p.session_ttl, d.session_ttl);
        assert_eq!(p.concurrency, MAX_CONCURRENCY);
    }

    #[tokio::test]
    async fn wal_roundtrip_over_local_storage() {
        let dir = std::env::temp_dir().join(format!("rxray-xdrive-wal-{}", new_session_id()));
        let storage = Storage::Local(LocalStorage::new(dir.to_str().unwrap()).unwrap());
        let p = Params {
            segment_bytes: 8,
            flush_interval: Duration::from_millis(2),
            min_poll_interval: Duration::from_millis(2),
            max_poll_interval: Duration::from_millis(5),
            ..Default::default()
        };

        let mut writer = WalWriter::new(storage.clone(), "streams/s1/c2s".to_string(), p.clone());
        writer.write(b"0123456789abcdefghij").unwrap();
        writer.close().await;

        let mut reader = WalReader::new(storage.clone(), "streams/s1/c2s".to_string(), p);
        let mut got = Vec::new();
        while let Some(chunk) = reader.rx.recv().await {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, b"0123456789abcdefghij");
        assert!(reader.take_err().is_none());
        // 读完即删
        assert!(storage.list("streams/s1/c2s").await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_commit_codec_matches_official() {
        let data = b"0123456789abcdef";
        let commit = encode_wal_commit(data);
        // 官方 `walCommitBytes` = magic(8) + 长度(8) + sha256(32)
        assert_eq!(commit.len(), WAL_COMMIT_BYTES);
        assert_eq!(&commit[..8], b"XDWALC01");
        assert_eq!(u64::from_be_bytes(commit[8..16].try_into().unwrap()), 16);
        assert!(valid_wal_commit(&commit, data));
        assert!(!valid_wal_commit(&commit, b"0123456789abcde")); // 长度不符
        assert!(!valid_wal_commit(&commit, b"0123456789abcdeX")); // sha 不符
        assert!(!valid_wal_commit(&commit[..47], data)); // 长度不对
        assert!(!valid_wal_commit(&commit, b"")); // 空分片不合法
        let mut bad = commit.clone();
        bad[1] = b'Z'; // magic 原本是 XDWALC01，改第二个字节
        assert!(!valid_wal_commit(&bad, data)); // magic 不对
    }

    #[test]
    fn commit_names_only_from_template_side() {
        assert_eq!(parse_commit_seq("000000007.commit"), Some(7));
        assert_eq!(parse_commit_seq("7.commit"), Some(7));
        assert_eq!(parse_commit_seq("-1.commit"), None);
        assert_eq!(parse_commit_seq("x.commit"), None);
        assert_eq!(parse_commit_seq("000000007.seg"), None);
        // 只有 template 后端需要 commit 副文件
        let dir = std::env::temp_dir().join(format!("rxray-xdrive-c-{}", new_session_id()));
        let local = Storage::Local(LocalStorage::new(dir.to_str().unwrap()).unwrap());
        assert!(!local.requires_wal_commit());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_storage_rejects_bad_names() {
        let dir = std::env::temp_dir().join(format!("rxray-xdrive-{}", new_session_id()));
        let s = LocalStorage::new(dir.to_str().unwrap()).unwrap();
        assert!(s.resolve("../etc/passwd").is_err());
        assert!(s.resolve("/").is_err());
        assert!(s.resolve("a/../../b").is_err());
        assert!(s.resolve("sessions/.xdrive-tmp-1").is_err());
        assert!(s.resolve("sessions/1-x").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn millis_seconds_capped_direct() {
        let fb = Duration::from_secs(7);
        assert_eq!(millis(None, fb), fb);
        assert_eq!(millis(Some(0), fb), fb);
        assert_eq!(millis(Some(250), fb), Duration::from_millis(250));
        assert_eq!(seconds(None, fb), fb);
        assert_eq!(seconds(Some(0), fb), fb);
        assert_eq!(seconds(Some(30), fb), Duration::from_secs(30));
        assert_eq!(capped(None, 100, 256), 100);
        assert_eq!(capped(Some(0), 100, 256), 100);
        assert_eq!(capped(Some(50), 100, 256), 50);
        assert_eq!(capped(Some(9999), 100, 256), 256);
    }

    #[test]
    fn params_from_settings_none_and_normal_values() {
        assert_eq!(
            Params::from_settings(None).segment_bytes,
            DEFAULT_SEGMENT_BYTES
        );
        let x = XdriveSettings {
            segment_bytes: Some(1024),
            flush_interval_ms: Some(200),
            poll_interval_ms: Some(100),
            max_poll_interval_ms: Some(500),
            eager_window_ms: Some(1500),
            hole_timeout_ms: Some(4000),
            session_ttl_seconds: Some(3600),
            concurrency: Some(4),
            ..Default::default()
        };
        let p = Params::from_settings(Some(&x));
        assert_eq!(p.segment_bytes, 1024);
        assert_eq!(p.flush_interval, Duration::from_millis(200));
        assert_eq!(p.min_poll_interval, Duration::from_millis(100));
        assert_eq!(p.max_poll_interval, Duration::from_millis(500));
        assert_eq!(p.eager_window, Duration::from_millis(1500));
        assert_eq!(p.hole_timeout, Duration::from_millis(4000));
        assert_eq!(p.session_ttl, Duration::from_secs(3600));
        assert_eq!(p.concurrency, 4);
    }

    #[test]
    fn object_name_zero_padding_and_suffix() {
        assert_eq!(
            object_name("streams/s/c2s", 0, SEG_SUFFIX),
            "streams/s/c2s/000000000.seg"
        );
        assert_eq!(object_name("p", 7, END_SUFFIX), "p/000000007.end");
        // 超过 9 位宽度时原样输出，不截断。
        assert_eq!(
            object_name("p", 1234567890123, ERR_SUFFIX),
            "p/1234567890123.err"
        );
    }

    #[test]
    fn prefix_helpers_build_official_layout() {
        assert_eq!(announce_name(123, "sess"), "sessions/123-sess");
        assert_eq!(session_prefix("sess"), "streams/sess");
        assert_eq!(uplink_prefix("sess"), "streams/sess/c2s");
        assert_eq!(downlink_prefix("sess"), "streams/sess/s2c");
    }

    #[test]
    fn parse_announce_edge_cases() {
        assert_eq!(parse_announce("007-abc"), Some(("abc", 7)));
        // 第一个 dash 分隔 nanos 与 session，session 自身可含 dash。
        assert_eq!(parse_announce("123-a-b"), Some(("a-b", 123)));
        assert_eq!(
            parse_announce("340282366920938463463374607431768211455-x"),
            Some(("x", u128::MAX))
        );
        assert_eq!(parse_announce(""), None);
        assert_eq!(parse_announce("-"), None);
        assert_eq!(parse_announce("abc-x"), None); // nanos 非数字
    }

    #[test]
    fn parse_entry_edge_cases() {
        assert_eq!(parse_entry("000000000.seg"), Some((0, SEG_SUFFIX)));
        assert_eq!(
            parse_entry("1234567890123.end"),
            Some((1234567890123, END_SUFFIX))
        );
        assert_eq!(parse_entry("noext"), None);
        assert_eq!(parse_entry("a.b.seg"), None); // seq 段含点，解析失败
        assert_eq!(parse_entry("000000007.SEG"), None); // 后缀大小写敏感
        assert_eq!(parse_entry(".seg"), None); // 空 seq
        assert_eq!(parse_entry("1-2.seg"), None); // 中间负号导致 parse 失败
    }

    #[test]
    fn local_storage_new_empty_root_and_dot_segment() {
        assert!(LocalStorage::new("").is_err());
        let dir = std::env::temp_dir().join(format!("rxray-xdrive-edge-{}", new_session_id()));
        let s = LocalStorage::new(dir.to_str().unwrap()).unwrap();
        assert!(s.resolve("a/./b").is_ok());
        assert!(s.resolve("").is_err());
        // 前导斜杠被当作空段跳过，映射到 root 内，不会逃逸。
        let abs = s.resolve("/etc/passwd").unwrap();
        assert!(abs.starts_with(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
